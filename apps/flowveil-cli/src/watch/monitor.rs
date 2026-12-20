// Licensed under the Apache License, Version 2.0.

//! Explicitly started per-user background sampling. Commands go to a private
//! Unix socket so stopping a stale monitor can never signal a reused PID.
use super::*;
use clap::{Args, Subcommand};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;

pub(super) const SOCKET: &str = ".control";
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
        /// Reuse a managed output path, preserving its inactive run in a sibling directory.
        #[arg(long)]
        archive_previous: bool,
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
    /// Compare newly observed files against a directory until task-end.
    TaskStart {
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
    },
    /// Save a private task report. Monitoring continues.
    TaskEnd {
        #[arg(long)]
        output: PathBuf,
        /// Only end the task with this start timestamp from status --json.
        #[arg(long)]
        started: Option<i64>,
    },
    /// Choose prompt capture for this run. Changing modes clears the timeline.
    Prompts {
        #[arg(long)]
        output: PathBuf,
        #[arg(value_enum)]
        mode: prompts::Mode,
    },
    /// Accept a local agent hook on stdin. Never writes a hook decision.
    Hook {
        #[arg(long)]
        output: PathBuf,
        #[arg(long, value_enum)]
        agent: prompts::Agent,
    },
    /// Show the monitor state and selected executables.
    Status {
        /// Return compact status JSON without captured paths or endpoints.
        #[arg(long)]
        json: bool,
        #[arg(long)]
        output: PathBuf,
    },
    /// Mark all current alerts read without reviewing or muting them.
    MarkAllRead {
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
            Action::Hook { output, agent } => {
                let _ = prompts::send(&output, agent);
                Ok(())
            }
            Action::Prompts { output, mode } => request(
                &output,
                match mode {
                    prompts::Mode::Off => b'O',
                    prompts::Mode::Metadata => b'M',
                    prompts::Mode::Preview => b'V',
                },
            ),
            Action::TaskStart { output, workspace } => {
                let root = workspace.canonicalize()?;
                task_request(
                    &output,
                    b'B',
                    root.to_str().ok_or("workspace must be UTF-8")?,
                )
            }
            Action::TaskEnd { output, started } => task_request(
                &output,
                b'E',
                &started.map(|v| v.to_string()).unwrap_or_default(),
            ),
            Action::MarkAllRead { output } => request(&output, b'A'),
            Action::Notifications { output, mode } => request(
                &output,
                match mode {
                    Delivery::On => b'+',
                    Delivery::Off => b'-',
                    Delivery::Test => b't',
                },
            ),
            Action::Status { output, json } => request(&output, if json { b'j' } else { b'?' }),
            Action::Pause { output } => request(&output, b'p'),
            Action::Resume { output } => request(&output, b'r'),
            Action::Stop { output } => request(&output, b'q'),
            Action::Start {
                executable,
                follow_releases,
                archive_previous,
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
                    if !archive_previous && output.try_exists()? {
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
                // Keep the lease alive until after the control socket is removed.
                let (_lease, prior) = prepare_output(&output, archive_previous)?;
                if let Some(prior) = prior {
                    inbox::restore(
                        &output,
                        &prior,
                        &mut worker.tracker.as_mut().unwrap().view.alerts,
                    );
                }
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

// Only opt-in managed directories carry this lease. Refuse unrelated
// directories (including older dashboards) and never trust a PID file.
pub(super) const LEASE: &str = ".flowveil-managed-v1";
fn prepare_output(
    output: &Path,
    managed: bool,
) -> Result<(Option<std::fs::File>, Option<PathBuf>)> {
    let mut prior = None;
    use rustix::fs::{flock, renameat_with, FlockOperation, RenameFlags, CWD};
    use std::fs::{DirBuilder, File};
    if managed && output.try_exists()? {
        let dir = output.symlink_metadata()?;
        if !dir.is_dir() || dir.mode() & 0o077 != 0 {
            return Err("expected a private managed monitor directory".into());
        }
        let lease = output.join(LEASE);
        let old = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&lease)?;
        let info = old.metadata()?;
        if !info.is_file()
            || info.mode() & 0o077 != 0
            || info.uid() != dir.uid()
            || info.nlink() != 1
        {
            return Err("invalid monitor lease".into());
        }
        flock(&old, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| "monitor is still running")?;
        if lease.symlink_metadata()?.ino() != info.ino()
            || output.symlink_metadata()?.ino() != dir.ino()
        {
            return Err("monitor output changed".into());
        }
        let mut name = output
            .file_name()
            .ok_or("invalid monitor output")?
            .to_os_string();
        name.push(chrono::Local::now().format("-%Y%m%d-%H%M%S-%f").to_string());
        let archive = output.with_file_name(name);
        renameat_with(CWD, output, CWD, &archive, RenameFlags::NOREPLACE)?;
        prior = Some(archive);
    }
    if !managed {
        DirBuilder::new().mode(0o700).create(output)?;
        return Ok((None, None));
    }
    // Publish the directory only once its lease is locked. A simultaneous
    // launch can never observe a newly-created, unlocked run.
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fresh = tempfile::Builder::new()
        .prefix(".flowveil-start-")
        .tempdir_in(parent)?;
    std::fs::set_permissions(fresh.path(), std::fs::Permissions::from_mode(0o700))?;
    let lease = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(fresh.path().join(LEASE))?;
    flock(&lease, FlockOperation::NonBlockingLockExclusive)?;
    renameat_with(CWD, fresh.path(), CWD, output, RenameFlags::NOREPLACE)?;
    let _ = fresh.keep();
    Ok((Some(lease), prior))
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

fn task_request(dir: &Path, command: u8, arg: &str) -> Result<()> {
    let length = u16::try_from(arg.len())?;
    let reply = exchange(
        dir,
        &[&[command][..], &length.to_be_bytes(), arg.as_bytes()].concat(),
    )?;
    display::line(format_args!("{}", display::visible(reply)))?;
    Ok(())
}

fn exchange(dir: &Path, packet: &[u8]) -> Result<String> {
    std::env::set_current_dir(dir)?;
    let mut socket =
        UnixStream::connect(SOCKET).map_err(|_| "no active monitor in the selected directory")?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.write_all(packet)?;
    let mut reply = String::new();
    socket.take(65536).read_to_string(&mut reply)?;
    if reply.is_empty() {
        return Err("monitor did not acknowledge the request".into());
    }
    if let Some(error) = reply.strip_prefix("Error: ") {
        return Err(error.to_owned().into());
    }
    Ok(reply)
}

fn request(dir: &Path, command: u8) -> Result<()> {
    let reply = exchange(dir, &[command])?;
    if command == b'j' {
        let status: serde_json::Value = serde_json::from_str(&reply)?;
        display::json(&status)?;
    } else {
        display::line(format_args!("{}", display::visible(reply)))?;
    }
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
    fn task(&self) -> Option<&scope::Task> {
        self.tracker.as_ref()?.view.task.as_ref()
    }

    fn interrupt_task(&mut self) {
        if let Some(task) = self.tracker.as_mut().and_then(|t| t.view.task.as_mut()) {
            task.interrupt();
        }
    }

    fn task_command(&mut self, cmd: u8, arg: &str) -> Result<String> {
        let active = self.task().filter(|t| t.ended.is_none());
        if cmd == b'B' {
            if active.is_some() {
                return Err("a task is already running".into());
            }
            if self.state == "Paused" {
                return Err("resume monitoring before starting a task".into());
            }
            let root = Path::new(arg);
            if !root.is_absolute() || !root.is_dir() || root.canonicalize()? != root {
                return Err("select an existing workspace directory".into());
            }
            // Refresh the baseline now so already-open files are not attributed to the task.
            self.tick();
            if self.state == "Unavailable" || self.latest.partial {
                return Err("could not obtain a complete starting sample. Retry task-start".into());
            }
            let at = chrono::Utc::now().timestamp_millis();
            let mut task = scope::Task::new(root.to_owned(), at);
            for p in self.latest.current.values() {
                if self.selected.paths.contains(&p.executable) {
                    task.identify(p);
                }
            }
            self.tracker
                .as_mut()
                .ok_or("task tracking unavailable")?
                .view
                .task = Some(task);
            Ok(format!("Task started ({at})"))
        } else {
            let task = active.ok_or("no task is running")?;
            if !arg.is_empty() && arg != task.started.to_string() {
                return Err("active task changed".into());
            }
            if self.state != "Paused" {
                self.tick();
            }
            self.tracker
                .as_mut()
                .ok_or("task tracking unavailable")?
                .view
                .task
                .as_mut()
                .ok_or("no task is running")?
                .finish(Path::new("."), chrono::Utc::now().timestamp_millis())
        }
    }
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
        let mut selected = self
            .selected
            .resolve(&self.targets, self.follow_releases, &current);
        // ps may retain a launch symlink, while configured targets are canonical.
        // Use the running image, not the present destination of a mutable link.
        let mut aliases = BTreeMap::new();
        let mut roots = BTreeSet::new();
        for (&id, p) in &current {
            if selected.paths.contains(&p.executable) {
                roots.insert(id);
            } else if let Some(path) =
                executable_path(id).filter(|path| selected.paths.contains(path))
            {
                aliases.insert(id, path);
                roots.insert(id);
            }
        }
        let mut next = snapshot(current, &roots, &self.rules, self.limits)?;
        if !aliases.is_empty() {
            for (pid, path) in aliases {
                if executable_path(pid).as_ref() != Some(&path) {
                    return Err("selected executable changed during sampling".into());
                }
                next.current.get_mut(&pid).unwrap().executable = path;
            }
            // The descriptor parser already applied exclusions for the launch name.
            next.files
                .retain(|(pid, path)| !self.rules.excludes(&next.current[pid].executable, path));
            selected = self
                .selected
                .resolve(&self.targets, self.follow_releases, &next.current);
        }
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
            self.interrupt_task();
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
        if next.partial {
            self.interrupt_task();
        }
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

    fn menu_status(&self) -> serde_json::Value {
        let alerts = self.tracker.as_ref().map(|t| &t.view.alerts);
        let (unread, unread_high) = alerts.map_or((0, 0), |a| a.unread());
        let now = chrono::Utc::now().timestamp_millis();
        serde_json::json!({
            "state": self.state,
            "task":self.task().map(scope::Task::status),
            "prompts": self.tracker.as_ref().map(|t|t.view.prompts.status()),
            "pid":std::process::id(),
            "processes":self.latest.current.len(),
            "targets":self.targets.len(),
            "active":self.selected.status.iter().filter(|s|s.active).count(),
            "notices":self.selected.status.iter().filter(|s|s.warning()).count(),
            "unread":unread, "unread_high":unread_high,
            "unread_archived":alerts.map_or(0, |a|a.inbox.iter().filter(|c|!c.read).count()),
            "archive_incomplete":alerts.is_some_and(|a|a.archive_incomplete),
            "high_recent":alerts.map_or(0, |a|a.recent_high(now)),
            "notifications":alerts.is_some_and(|a|a.notifications.enabled),
            "sample_ms":self.history.back().map(|s|s.at),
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
        let mut prompts_dirty = false;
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
                    || prompts_dirty
                    || previous != self.state
                    || last_write.elapsed() >= Duration::from_secs(60)
                {
                    self.publish(&dashboard)?;
                    prompts_dirty = false;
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
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue
                }
                Err(err) => return Err(err.into()),
            };
            // A hook can time out while a sample is being collected. On
            // macOS a queued, disconnected client can still be accepted but
            // setting its timeout returns EINVAL. Drop only that client.
            let timeout = Some(Duration::from_millis(500));
            if stream.set_nonblocking(false).is_err()
                || stream.set_read_timeout(timeout).is_err()
                || stream.set_write_timeout(timeout).is_err()
            {
                continue;
            }
            let mut cmd = [0];
            if stream.read_exact(&mut cmd).is_err() {
                continue;
            }
            match cmd[0] {
                b'H' => {
                    if self.state != "Paused" {
                        if let Some(t) = &mut self.tracker {
                            if t.view.prompts.mode != prompts::Mode::Off
                                && t.view
                                    .prompts
                                    .receive(
                                        &mut stream,
                                        &self.latest,
                                        prompts::FilePolicy {
                                            rules: &self.rules,
                                            monitored: &self.selected.paths,
                                            sensitive: &t.sensitive,
                                            trust: self.trust.as_ref().map(|t| &t.controls),
                                        },
                                    )
                                    .is_ok()
                            {
                                t.view.prompts.flush_policy(&mut t.view.alerts);
                                prompts_dirty = true;
                            }
                        }
                    }
                    continue;
                }
                mode @ (b'O' | b'M' | b'V') => {
                    if let Some(t) = &mut self.tracker {
                        t.view.prompts.set(match mode {
                            b'M' => prompts::Mode::Metadata,
                            b'V' => prompts::Mode::Preview,
                            _ => prompts::Mode::Off,
                        });
                    }
                    self.publish(&dashboard)?;
                    let _ = write!(stream, "Prompt timeline updated");
                    continue;
                }
                action @ (b'B' | b'E') => {
                    let mut length = [0; 2];
                    if stream.read_exact(&mut length).is_err() {
                        continue;
                    }
                    let mut bytes = vec![0; usize::from(u16::from_be_bytes(length))];
                    if stream.read_exact(&mut bytes).is_err() {
                        continue;
                    }
                    let Ok(arg) = std::str::from_utf8(&bytes) else {
                        continue;
                    };
                    match self.task_command(action, arg) {
                        Ok(reply) => {
                            self.publish(&dashboard)?;
                            last_write = Instant::now();
                            next = last_write + Duration::from_secs(2);
                            let _ = write!(stream, "{reply}");
                        }
                        Err(error) => {
                            let _ = write!(stream, "Error: {error}");
                        }
                    }
                    continue;
                }
                b'A' => {
                    if let Some(t) = &mut self.tracker {
                        t.view.alerts.mark_all_read();
                    }
                }
                b'j' => {
                    let _ = serde_json::to_writer(&mut stream, &self.menu_status());
                    continue;
                }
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
                    self.interrupt_task();
                    self.health
                        .interrupt(chrono::Utc::now().timestamp_millis(), "Manual pause");
                    self.state = "Paused";
                    self.gap = true;
                }
                b'r' if self.state == "Paused" => self.tick(),
                b'q' => {
                    if self.task().is_some_and(|t| t.ended.is_none()) {
                        // Always honor stop. The final dashboard retains the evidence
                        // even if creating the separate task report failed.
                        if self.task_command(b'E', "").is_err() {
                            self.interrupt_task();
                        }
                    }
                    self.state = "Stopped";
                }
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
    fn managed_output_never_moves_active_or_unrelated_directories() {
        let root = tempfile::tempdir().unwrap();
        let live = root.path().join("live");
        let lease = prepare_output(&live, true).unwrap();
        std::fs::write(live.join("index.html"), b"previous").unwrap();
        assert!(prepare_output(&live, true).is_err());
        assert!(prepare_output(&live, false).is_err());
        assert!(live.join("index.html").is_file());
        drop(lease);
        let _new = prepare_output(&live, true).unwrap();
        assert!(!live.join("index.html").exists());
        let old = root
            .path()
            .read_dir()
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p != &live)
            .unwrap();
        assert_eq!(std::fs::read(old.join("index.html")).unwrap(), b"previous");
        let other = root.path().join("unmanaged");
        prepare_output(&other, false).unwrap();
        assert!(prepare_output(&other, true).is_err());
        assert!(other.exists());
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&old, &link).unwrap();
        assert!(prepare_output(&link, true).is_err());
    }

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
