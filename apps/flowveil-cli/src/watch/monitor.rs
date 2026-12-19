// Licensed under the Apache License, Version 2.0.

//! Explicitly started per-user background sampling. Commands go to a private
//! Unix socket so stopping a stale monitor can never signal a reused PID.
use super::*;
use clap::{Args, Subcommand};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;

const SOCKET: &str = ".control";
const MAX_SAMPLES: usize = 600;
const POLL: Duration = Duration::from_millis(150);

#[derive(Args)]
pub struct Monitor {
    #[command(subcommand)]
    action: Action,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Delivery {
    On,
    Off,
    Test,
}

#[derive(Subcommand)]
enum Action {
    /// Follow all instances of these executables, including future launches.
    Start {
        #[arg(
            long,
            required = true,
            help = "Absolute executable path. Repeat for multiple agents"
        )]
        executable: Vec<PathBuf>,
        /// Also follow the current symlink within a releases/VERSION installation.
        #[arg(long)]
        follow_releases: bool,
        #[arg(
            long,
            help = "New private directory for the dashboard and control socket"
        )]
        output: PathBuf,
        #[arg(long, help = "File exclusions applied before building snapshots")]
        allowlist: Option<PathBuf>,
        #[arg(long, help = "Workspace directory. Repeat to include additional roots")]
        workspace: Vec<PathBuf>,
        /// Send rate-limited, redacted high-priority macOS notifications.
        #[arg(long)]
        notify: bool,
        /// Compare workspace file metadata while a target is active.
        #[arg(long, requires = "workspace")]
        audit_workspace: bool,
        #[arg(
            long,
            help = "Additional sensitive absolute file or directory path. Repeatable"
        )]
        sensitive_path: Vec<PathBuf>,
        #[arg(
            long,
            help = "Private SQLite baseline for reuse across runs. Default is in memory"
        )]
        baseline: Option<PathBuf>,
        /// Private aggregate file for up to seven local dates across monitor runs.
        #[arg(long)]
        daily_store: Option<PathBuf>,
        #[arg(
            long,
            help = "Enable exact file trust controls on loopback with a private rule store"
        )]
        trust_store: Option<PathBuf>,
        #[arg(
            long,
            help = "Stay attached to the terminal instead of starting in the background"
        )]
        foreground: bool,
    },
    /// Show the monitor state and selected executables.
    Status {
        #[arg(long)]
        output: PathBuf,
    },
    /// Change desktop notifications for this run or send a test.
    Notifications {
        #[arg(long)]
        output: PathBuf,
        #[arg(value_enum)]
        mode: Delivery,
    },
    /// Suspend process and file sampling.
    Pause {
        #[arg(long)]
        output: PathBuf,
    },
    /// Resume sampling after a pause.
    Resume {
        #[arg(long)]
        output: PathBuf,
    },
    /// Stop the monitor and leave the monitored programs alone.
    Stop {
        #[arg(long)]
        output: PathBuf,
    },
}

impl Monitor {
    pub fn run(self, limits: InputLimits) -> Result<()> {
        match self.action {
            Action::Notifications { output, mode } => request(
                &output,
                match mode {
                    Delivery::On => b'+',
                    Delivery::Off => b'-',
                    Delivery::Test => b't',
                },
            ),
            Action::Status { output } => request(&output, b'?'),
            Action::Pause { output } => request(&output, b'p'),
            Action::Resume { output } => request(&output, b'r'),
            Action::Stop { output } => request(&output, b'q'),
            Action::Start {
                executable,
                follow_releases,
                output,
                allowlist,
                workspace,
                audit_workspace,
                notify,
                sensitive_path,
                baseline,
                daily_store,
                trust_store,
                foreground,
            } => {
                let mut targets = BTreeSet::new();
                for path in executable {
                    if !path.is_absolute()
                        || !path.is_file()
                        || path.metadata()?.permissions().mode() & 0o111 == 0
                    {
                        return Err(
                            "--executable requires an absolute path to an executable file".into(),
                        );
                    }
                    let path = path.canonicalize()?;
                    if path == std::env::current_exe()? {
                        return Err("cannot monitor Flowveil itself".into());
                    }
                    targets.insert(
                        path.into_os_string()
                            .into_string()
                            .map_err(|_| "executable paths must be UTF-8")?,
                    );
                }
                if workspace
                    .iter()
                    .any(|p| !p.is_dir() || p.to_str().is_none())
                {
                    return Err("--workspace must point to an existing UTF-8 directory".into());
                }
                if sensitive_path.iter().any(|p| {
                    !p.is_absolute()
                        || p.to_str().is_none()
                        || p.components().any(|c| c == std::path::Component::ParentDir)
                }) {
                    return Err(
                        "--sensitive-path requires an absolute UTF-8 path without '..'".into(),
                    );
                }
                let rules = FileAllowlist::load(allowlist.as_deref())?;
                if !foreground {
                    if output.try_exists()? {
                        return Err("monitor output directory already exists".into());
                    }
                    return launch(&output);
                }
                let mut worker = Worker::new(targets, rules, limits);
                worker.follow_releases = follow_releases;
                if audit_workspace {
                    worker.audit = Some(changes::Audit::new(
                        &workspace,
                        &output,
                        &[
                            baseline.as_deref(),
                            trust_store.as_deref(),
                            daily_store.as_deref(),
                            allowlist.as_deref(),
                        ],
                    )?);
                }
                worker.trust = trust_store.map(trust::Trust::new).transpose()?;
                worker.tracker = Some(review::Tracker::new(
                    workspace,
                    baseline.as_deref(),
                    sensitive_path,
                )?);
                worker
                    .tracker
                    .as_mut()
                    .unwrap()
                    .view
                    .alerts
                    .notifications
                    .enabled = notify;
                if let Some(path) = daily_store {
                    worker.tracker.as_mut().unwrap().journal = daily::Journal::open(path)?;
                }
                std::fs::DirBuilder::new().mode(0o700).create(&output)?;
                // A short relative socket path works even under long home paths.
                std::env::set_current_dir(&output)?;
                let listener = UnixListener::bind(SOCKET)?;
                let inode = std::fs::symlink_metadata(SOCKET)?.ino();
                let result = worker.serve(&listener, inode);
                if std::fs::symlink_metadata(SOCKET).is_ok_and(|m| m.ino() == inode) {
                    let _ = std::fs::remove_file(SOCKET);
                }
                result
            }
        }
    }
}

fn launch(output: &Path) -> Result<()> {
    let mut child = Command::new(std::env::current_exe()?)
        .args(std::env::args_os().skip(1))
        .arg("--foreground")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // The worker sends a single ready line after publishing the first page.
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut ready)?;
    if ready.trim() != "Ready" {
        let _ = child.wait();
        return Err("monitor failed to start. Retry with --foreground and a new output directory for details".into());
    }
    display::line(format_args!(
        "Monitor started (PID {}). Dashboard: {}",
        child.id(),
        display::visible(output.join("index.html").display())
    ))?;
    Ok(())
}

fn request(dir: &Path, command: u8) -> Result<()> {
    std::env::set_current_dir(dir)?;
    let mut socket =
        UnixStream::connect(SOCKET).map_err(|_| "no active monitor in the selected directory")?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.write_all(&[command])?;
    let mut reply = String::new();
    socket.take(65536).read_to_string(&mut reply)?;
    if reply.is_empty() {
        return Err("monitor did not acknowledge the request".into());
    }
    display::line(format_args!("{}", display::visible(reply)))?;
    Ok(())
}

struct Worker {
    health: health::Health,
    audit: Option<changes::Audit>,
    trust: Option<trust::Trust>,
    tracker: Option<review::Tracker>,
    targets: BTreeSet<String>,
    selected: targets::Selection,
    follow_releases: bool,
    rules: FileAllowlist,
    limits: InputLimits,
    latest: Snapshot,
    history: VecDeque<Sample>,
    recent: VecDeque<(i64, String, String)>,
    state: &'static str,
    partial: bool,
    gap: bool,
}

impl Worker {
    fn new(targets: BTreeSet<String>, rules: FileAllowlist, limits: InputLimits) -> Self {
        Self {
            tracker: None,
            audit: None,
            trust: None,
            health: health::Health::default(),
            targets,
            selected: targets::Selection::default(),
            follow_releases: false,
            rules,
            limits,
            latest: Snapshot::default(),
            history: VecDeque::new(),
            recent: VecDeque::new(),
            state: "Waiting",
            partial: false,
            gap: true,
        }
    }

    fn sample(&mut self) -> Result<Snapshot> {
        let current = processes(self.limits.max_bytes)?;
        let selected = self
            .selected
            .resolve(&self.targets, self.follow_releases, &current);
        let roots = current
            .iter()
            .filter_map(|(&id, p)| selected.paths.contains(&p.executable).then_some(id))
            .collect();
        let mut next = snapshot(current, &roots, &self.rules, self.limits)?;
        if let (Some(trust), Some(tracker)) = (&self.trust, &self.tracker) {
            next.files.retain(|(pid, path)| {
                tracker.protected(path)
                    || !trust::exact(&next.current[pid].executable, path)
                        .is_some_and(|id| trust.controls.rules.contains_key(&id))
            });
        }
        self.selected = selected;
        Ok(next)
    }

    fn tick(&mut self) {
        let Ok(next) = self.sample() else {
            let at = chrono::Utc::now().timestamp_millis();
            self.health.failure(at);
            if let Some(t) = &mut self.tracker {
                t.journal.failure(at);
            }
            self.state = "Unavailable";
            self.partial = true;
            self.gap = true;
            return;
        };
        if let Some(t) = &mut self.tracker {
            t.view.listeners = network::observe(&next.peers, self.limits.max_bytes);
        }
        self.record(next);
    }

    fn record(&mut self, next: Snapshot) {
        self.partial |= next.partial;
        self.state = if next.current.is_empty() {
            "Waiting"
        } else {
            "Sampling"
        };
        let at = chrono::Utc::now().timestamp_millis();
        self.gap |= self.health.sample(at, next.partial);
        for (owner, path) in next.files.difference(&self.latest.files) {
            self.recent
                .push_front((at, next.current[owner].name().to_owned(), path.clone()));
            self.recent.truncate(12);
        }
        let prior = self
            .history
            .back()
            .filter(|_| !self.gap)
            .map(|s| (&self.latest, s.at));
        let sample = next.sample(at, prior);
        if let Some(t) = &mut self.tracker {
            if !next.partial {
                t.journal.targets(
                    at,
                    &self.selected.status,
                    self.health.resumed_from_sleep(at),
                );
            }
            if let Some(audit) = &mut self.audit {
                let before = audit.total();
                audit.observe(
                    at,
                    &next,
                    sample.appeared.map(|_| &self.latest),
                    &self.selected.paths,
                    &self.rules,
                    t,
                );
                t.view.alerts.workspace(at, audit.delta(before));
            }
            t.observe(
                &next,
                &self.selected.paths,
                at,
                sample.appeared.map(|_| &self.latest),
            );
        }
        self.history.push_back(sample);
        self.gap = false;
        if self.history.len() > MAX_SAMPLES {
            self.history.pop_front();
        }
        self.latest = next;
    }

    fn publish(&mut self, dashboard: &Dashboard) -> Result<()> {
        let label = self
            .targets
            .iter()
            .map(|s| s.rsplit('/').next().unwrap_or(s))
            .collect::<Vec<_>>()
            .join(", ");
        let at = chrono::Utc::now().timestamp_millis();
        self.health.refresh(at);
        let visits = self.history.len() as u64;
        if let Some(t) = &mut self.tracker {
            if let Some(trust) = &self.trust {
                t.view.alerts.match_rules(&trust.controls.expected);
            }
            t.journal
                .publish(at, matches!(self.state, "Stopped" | "Paused"), dashboard);
        }
        dashboard.publish(&Frame {
            changes: self.audit.as_ref(),
            daily: self.tracker.as_ref().map(|t| t.journal.ready),
            health: Some(&self.health),
            targets: Some(&self.selected.status),
            controls: self
                .trust
                .as_ref()
                .filter(|_| self.state != "Stopped")
                .map(|t| &t.controls),
            review: self.tracker.as_ref().map(|t| &t.view),
            series: self.history.make_contiguous(),
            name: &label,
            at,
            remaining: u64::from(self.state != "Stopped"),
            state: Some(self.state),
            visits,
            rules: self.rules.rule_count(),
            partial: self.partial,
            processes: self
                .latest
                .current
                .iter()
                .map(|(&id, p)| (id, (p.name(), p.parent)))
                .collect(),
            files: &self.latest.files,
            peers: &self.latest.peers,
            recent: &self.recent,
        })
    }

    fn serve(&mut self, listener: &UnixListener, inode: u64) -> Result<()> {
        listener.set_nonblocking(true)?;
        let dashboard =
            Dashboard::new(Path::new("."), self.trust.as_ref().map(|t| t.controls.port))?;
        self.tick();
        self.publish(&dashboard)?;
        display::line(format_args!("Ready"))?;
        let mut last_write = Instant::now();
        let mut next = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(t) = &mut self.tracker {
                t.view.alerts.notifications.poll();
            }
            if Instant::now() >= next {
                if std::fs::symlink_metadata(SOCKET)?.ino() != inode {
                    return Err("control socket changed".into());
                }
                let previous = self.state;
                if self.state != "Paused" {
                    self.tick();
                }
                // Preserve a heartbeat without constantly rewriting an idle page.
                if self.state == "Sampling"
                    || previous != self.state
                    || last_write.elapsed() >= Duration::from_secs(60)
                {
                    self.publish(&dashboard)?;
                    last_write = Instant::now();
                }
                next = Instant::now() + Duration::from_secs(2);
            }
            if let (Some(trust), Some(tracker)) = (&mut self.trust, &mut self.tracker) {
                if trust.poll(tracker) {
                    self.publish(&dashboard)?;
                    last_write = Instant::now();
                }
            }
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(POLL);
                    continue;
                }
                Err(err) => return Err(err.into()),
            };
            stream.set_read_timeout(Some(Duration::from_millis(500)))?;
            stream.set_write_timeout(Some(Duration::from_millis(500)))?;
            let mut cmd = [0];
            if stream.read_exact(&mut cmd).is_err() {
                continue;
            }
            match cmd[0] {
                action @ (b'+' | b'-' | b't') => {
                    if let Some(t) = &mut self.tracker {
                        let reply = t.view.alerts.notifications.control(action);
                        self.publish(&dashboard)?;
                        last_write = Instant::now();
                        let _ = write!(stream, "{reply}");
                    }
                    continue;
                }
                b'p' => {
                    self.health
                        .interrupt(chrono::Utc::now().timestamp_millis(), "Manual pause");
                    self.state = "Paused";
                    self.gap = true;
                }
                b'r' if self.state == "Paused" => self.tick(),
                b'q' => self.state = "Stopped",
                b'?' | b'r' => (),
                _ => continue,
            }
            if cmd[0] != b'?' {
                self.publish(&dashboard)?;
                last_write = Instant::now();
            }
            let _ = write!(
                stream,
                "{} · PID {} · {} processes ({}/{} targets matched, {} notices) · {}",
                self.state,
                std::process::id(),
                self.latest.current.len(),
                self.selected.status.iter().filter(|s| s.active).count(),
                self.targets.len(),
                self.selected.status.iter().filter(|s| s.warning()).count(),
                self.targets.iter().cloned().collect::<Vec<_>>().join(", ")
            );
            if self.state == "Stopped" {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_a_bounded_window_across_launches() {
        let mut worker = Worker::new(
            BTreeSet::new(),
            FileAllowlist::default(),
            InputLimits::default(),
        );
        for pid in 1..=(MAX_SAMPLES + 1) as u32 {
            let mut sample = Snapshot::default();
            sample.current.insert(
                pid,
                Process {
                    executable: "/agent".into(),
                    parent: 1,
                    started: pid.to_string(),
                },
            );
            sample.files.insert((pid, format!("/file-{pid}")));
            worker.record(sample);
        }
        worker.record(Snapshot::default());
        assert_eq!(worker.state, "Waiting");
        assert!(worker.latest.files.is_empty());
        assert_eq!(worker.history.len(), MAX_SAMPLES);
        assert_eq!(worker.recent.len(), 12);
        assert_eq!(
            worker.recent.front().unwrap().2,
            format!("/file-{}", MAX_SAMPLES + 1)
        );
    }
}
