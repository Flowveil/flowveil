// Licensed under the Apache License, Version 2.0.

//! Opt-in local hook adapter. Never forward raw hook JSON or read transcripts.
mod intent;

use super::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::unix::net::UnixStream;

#[derive(Clone, Copy, Default, PartialEq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Off,
    /// Keep timing and tool names only.
    Metadata,
    /// Also save masked prompt excerpts and supported tool file paths.
    Preview,
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Agent {
    Codex,
    Claude,
}

impl Agent {
    fn matches(self, process: &Process) -> bool {
        match self {
            Self::Codex => process.name().eq_ignore_ascii_case("codex"),
            Self::Claude => ["claude", "claude.exe"]
                .iter()
                .any(|n| process.name().eq_ignore_ascii_case(n)),
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
enum Kind {
    UserPromptSubmit,
    PreToolUse,
    PostToolUse,
    PostToolUseFailure,
    Stop,
}

#[derive(Deserialize, Serialize)]
struct Signal {
    agent: Agent,
    parent: u32,
    session: String,
    turn: Option<String>,
    kind: Kind,
    tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    call: Option<String>,
    preview: Option<String>,
    redacted: bool,
}

fn fingerprint(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))[..32].into()
}

// Withhold the whole excerpt rather than partially masking a suspected secret.
// This is best effort. Metadata mode is the option for private conversations.
fn excerpt(text: &str) -> Option<String> {
    let lower = text.to_lowercase();
    if [
        "password",
        "passwd",
        "api_key",
        "apikey",
        "api key",
        "api-key",
        "token",
        "bearer",
        "secret",
        "authorization",
        "private key",
        "sk-",
        "ghp_",
        "github_pat_",
        "akia",
        "cookie",
        "密码",
        "密钥",
        "口令",
        "令牌",
        "凭证",
        "://",
        "@",
    ]
    .iter()
    .any(|s| lower.contains(s))
        || text
            .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '+' | '/'))
            .any(|word| word.len() >= 24)
    {
        return None;
    }
    let mut result = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(161)
        .collect::<String>();
    if result.chars().count() > 160 {
        result.pop();
        result.push('…');
    }
    Some(result)
}

// Extract one literal operand without invoking a shell, resolving symlinks or
// retaining the command. Reject ambiguous syntax instead of guessing.
fn shell_operand(command: &str) -> Option<&str> {
    if command.chars().any(char::is_control) {
        return None;
    }
    let (program, args) = command.trim().split_once(' ')?;
    if !matches!(
        program,
        "cat" | "/bin/cat" | "head" | "/usr/bin/head" | "tail" | "/usr/bin/tail"
    ) {
        return None;
    }
    let args = args.trim_start();
    let arg = args.strip_prefix("-- ").unwrap_or(args).trim_start();
    let operand = match arg.chars().next()? {
        q @ ('\'' | '"') => arg.strip_prefix(q)?.strip_suffix(q)?,
        _ if arg.contains(char::is_whitespace) => return None,
        _ => arg,
    };
    (!operand.starts_with('-')
        && operand
            .chars()
            .all(|c| c.is_alphanumeric() || " ./_-".contains(c)))
    .then_some(operand)
}

fn file_path(raw: &serde_json::Value) -> Option<String> {
    let input = raw.get("tool_input")?;
    let operand = match raw.get("tool_name")?.as_str()? {
        "Read" | "Edit" | "MultiEdit" | "Write" => input.get("file_path")?.as_str()?,
        "Bash" => shell_operand(input.get("command")?.as_str()?)?,
        _ => return None,
    };
    if operand.trim().is_empty()
        || operand.starts_with('~')
        || operand.ends_with('/')
        || operand.contains("://")
    {
        return None;
    }
    let mut path = PathBuf::from(operand);
    if path.is_relative() {
        let cwd = input.get("workdir").or_else(|| raw.get("cwd"))?.as_str()?;
        path = PathBuf::from(cwd).join(path);
    }
    let normalized: PathBuf = path.components().collect();
    let path = normalized.to_str()?;
    valid_target(path).then(|| path.to_owned())
}

fn valid_target(path: &str) -> bool {
    path.len() <= 1024
        && path.starts_with('/')
        && !path.contains(char::is_control)
        && !path[1..]
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
}

#[derive(Serialize)]
struct Target {
    path: String,
    sensitive: bool,
    observation: Option<u64>,
}

pub(super) struct FilePolicy<'a> {
    pub rules: &'a FileAllowlist,
    pub monitored: &'a BTreeSet<String>,
    pub trust: Option<&'a trust::Controls>,
    pub sensitive: &'a [PathBuf],
}

impl FilePolicy<'_> {
    fn target(&self, e: &Signal, latest: &Snapshot) -> Option<Target> {
        let path = e.path.as_deref()?;
        let owner = latest.current.get(&e.parent)?;
        // A hook cannot identify the eventual descriptor owner. Respect
        // exclusions even if scoped to another executable in the tree.
        if e.kind != Kind::PreToolUse
            || !matches!(
                e.tool.as_deref(),
                Some("Read" | "Edit" | "MultiEdit" | "Write" | "Bash")
            )
            || !valid_target(path)
            || !e.agent.matches(owner)
            || !self.monitored.contains(&owner.executable)
            || self.rules.excludes_unattributed(path)
        {
            return None;
        }
        let sensitive =
            flowveil_detection::assets::asset_hint(std::path::Path::new(path), self.sensitive)
                .is_some();
        if !sensitive
            && self
                .trust
                .filter(|c| !c.rules.is_empty())
                .is_some_and(|controls| {
                    latest
                        .current
                        .values()
                        .map(|p| p.executable.as_str())
                        .chain(["/bin/cat", "/usr/bin/head", "/usr/bin/tail"])
                        .any(|exe| {
                            trust::exact(exe, path)
                                .is_some_and(|id| controls.rules.contains_key(&id))
                        })
                })
        {
            return None;
        }
        Some(Target {
            path: path.to_owned(),
            sensitive,
            observation: None,
        })
    }
}

fn parse(raw: &serde_json::Value, agent: Agent, preview: bool) -> Option<Signal> {
    let field = |k: &str| raw.get(k)?.as_str().filter(|s| !s.is_empty());
    let kind: Kind = serde_json::from_value(raw.get("hook_event_name")?.clone()).ok()?;
    let session = fingerprint(field("session_id")?);
    let turn = field(match agent {
        Agent::Codex => "turn_id",
        Agent::Claude => "prompt_id",
    })
    .map(fingerprint);
    let tool = field("tool_name").map(|s| s.chars().take(80).collect());
    let call = field("tool_use_id").map(fingerprint);
    let path = (preview && kind == Kind::PreToolUse)
        .then(|| file_path(raw))
        .flatten();
    let save = preview && kind == Kind::UserPromptSubmit;
    let preview = if save {
        excerpt(field("prompt")?)
    } else {
        None
    };
    Some(Signal {
        agent,
        parent: rustix::process::getppid().map_or(0, |p| p.as_raw_nonzero().get() as u32),
        kind,
        session,
        turn,
        tool,
        path,
        call,
        redacted: save && preview.is_none(),
        preview,
    })
}

// stdin is consumed even with collection off. Hook failures do not change the
// agent's decision or print input into a terminal. The worker selects the mode.
pub fn send(output: &std::path::Path, agent: Agent) -> Result<()> {
    const MAX: u64 = 1 << 20;
    let mut input = Vec::new();
    std::io::stdin().take(MAX + 1).read_to_end(&mut input)?;
    if input.len() as u64 > MAX {
        return Ok(());
    }
    std::env::set_current_dir(output)?;
    let mut socket = UnixStream::connect(super::monitor::SOCKET)?;
    let timeout = Some(Duration::from_millis(900));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)?;
    socket.write_all(b"H")?;
    let mut mode = [0];
    socket.read_exact(&mut mode)?;
    if !matches!(mode[0], b'm' | b'v') {
        return Ok(());
    }
    let raw = serde_json::from_slice(&input)?;
    if let Some(event) = parse(&raw, agent, mode[0] == b'v') {
        let data = serde_json::to_vec(&event)?;
        socket.write_all(&u16::try_from(data.len())?.to_be_bytes())?;
        socket.write_all(&data)?;
    }
    Ok(())
}

const RECENT_MS: i64 = 10_000;
const CONTEXT_MS: i64 = 900_000;
const AUDIT_PER_TURN: usize = 64;
const AUDIT_TOTAL: usize = 256;

#[derive(Serialize)]
struct Tool {
    name: String,
    at: i64,
    exact: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<Target>,
    #[serde(skip)]
    pending: bool,
    result: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    finding: Option<u64>,
    #[serde(skip)]
    call: Option<String>,
}

#[derive(Serialize)]
struct Turn {
    number: u64,
    session_number: u64,
    agent: Agent,
    at: i64,
    ended: Option<i64>,
    preview: Option<String>,
    redacted: bool,
    #[serde(skip)]
    restrictions: intent::Restrictions,
    tools: VecDeque<Tool>,
    links: VecDeque<(u64, &'static str)>,
    // Finding ID, sample index, observation ID and original link basis.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    alert_links: Vec<(u64, usize, u64, &'static str)>,
    // The request that qualified this turn for each pinned observation.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    alert_reasons: BTreeMap<u64, ToolReason>,
    // Unlike pins to current cards, these survive regrouping and replay eviction.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    audit: Vec<Audit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_dropped: Option<u64>,
    // Concurrent turns are context only. Never enter them in the replay links.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    alert_contexts: Vec<(u64, usize, bool)>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    missing_submit: bool,
    #[serde(skip)]
    session: String,
    #[serde(skip)]
    key: Option<String>,
    #[serde(skip)]
    process: Option<(u32, Process)>,
    #[serde(skip)]
    eligible: bool,
}

// Keep only the already permitted fields, never a command or a raw call ID.
// A qualifying request explains the estimate, not which tool caused the event.
#[derive(Serialize, Clone)]
struct ToolReason {
    at: i64,
    name: String,
    exact: bool,
    kind: &'static str,
}

#[derive(Serialize)]
struct Audit {
    finding: u64,
    sample: usize,
    observation: u64,
    at: i64,
    kind: &'static str,
    resource: String,
    chain: activity::Lineage,
    basis: &'static str,
    reason: ToolReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    boundary: Option<&'static str>,
    high: bool,
    risk: &'static str,
}

impl Audit {
    fn order(&self) -> (u64, u64) {
        (self.observation, self.finding)
    }
}

enum Association {
    Link(u64, &'static str, ToolReason),
    Context { numbers: Vec<u64>, baseline: bool },
}

impl Turn {
    fn discard_oldest(&mut self) {
        self.audit.pop();
        *self.audit_dropped.get_or_insert(0) += 1;
    }

    fn same_process(&self, root: u32, owner: &Process) -> bool {
        self.process
            .as_ref()
            .is_some_and(|(pid, p)| *pid == root && p == owner)
    }

    fn in_context(&self, at: i64, root: u32, owner: &Process) -> bool {
        let last = self.tools.back().map_or(self.at, |tool| tool.at);
        self.ended.is_none()
            && self.same_process(root, owner)
            && self.at <= at
            && (0..=CONTEXT_MS).contains(&at.saturating_sub(last))
    }

    fn candidate(&self, at: i64, root: u32, owner: &Process) -> Option<(usize, &'static str)> {
        if !self.eligible || !self.agent.matches(owner) {
            return None;
        }
        let same = self.same_process(root, owner);
        if !same && (self.process.is_some() || self.missing_submit) {
            return None;
        }
        let last = self.tools.back()?;
        if (0..=RECENT_MS).contains(&at.saturating_sub(last.at)) {
            return Some((self.tools.len() - 1, "recent"));
        }
        self.tools
            .iter()
            .rposition(|tool| same && tool.outstanding(at))
            .map(|i| (i, "outstanding"))
    }
}

impl Tool {
    fn outstanding(&self, at: i64) -> bool {
        self.pending
            && self.call.is_some()
            && (0..=CONTEXT_MS).contains(&at.saturating_sub(self.at))
    }

    fn matches_path(&self, at: i64, path: &str) -> bool {
        self.pending
            && self.file.as_ref().is_some_and(|file| file.path == path)
            && ((0..=RECENT_MS).contains(&at.saturating_sub(self.at)) || self.outstanding(at))
    }
}

#[derive(Default, Serialize)]
pub(super) struct Timeline {
    #[serde(skip)]
    serial: u64,
    // Keep deduplication keys unique across capture resets without exposing
    // the number of prior turns in the new timeline.
    #[serde(skip)]
    offset: u64,
    // One accepted hook updates at most one tool before the worker flushes it.
    #[serde(skip)]
    changed_edit: Option<(usize, usize)>,
    // Share one bounded lookup across turns, including observations that
    // have already left the 32-step display window in the same sample.
    #[serde(skip)]
    recent: BTreeMap<u64, Association>,
    pub mode: Mode,
    turns: VecDeque<Turn>,
    unmatched: u64,
}

impl Timeline {
    pub fn status(&self) -> serde_json::Value {
        let count = self
            .turns
            .iter()
            .filter(|turn| !turn.missing_submit)
            .count();
        serde_json::json!({"mode":self.mode,"count":count})
    }
    pub fn set(&mut self, mode: Mode) {
        if self.mode != mode || mode == Mode::Off {
            *self = Self {
                offset: self.offset + self.serial,
                mode,
                ..Self::default()
            };
        }
    }
    pub fn receive(
        &mut self,
        socket: &mut UnixStream,
        latest: &Snapshot,
        files: FilePolicy<'_>,
    ) -> Result<()> {
        let mode = match self.mode {
            Mode::Off => return Ok(()),
            Mode::Metadata => b'm',
            Mode::Preview => b'v',
        };
        socket.write_all(&[mode])?;
        let mut size = [0; 2];
        socket.read_exact(&mut size)?;
        let length = u16::from_be_bytes(size) as usize;
        if length > 4096 {
            return Ok(());
        }
        let mut bytes = vec![0; length];
        socket.read_exact(&mut bytes)?;
        let e: Signal = serde_json::from_slice(&bytes)?;
        let file = if self.mode == Mode::Preview {
            files.target(&e, latest)
        } else {
            None
        };
        let unmonitored = e.kind == Kind::PreToolUse
            && !latest
                .current
                .get(&e.parent)
                .is_some_and(|p| files.monitored.contains(&p.executable));
        self.ingest(e, latest, chrono::Utc::now().timestamp_millis(), file);
        if unmonitored {
            self.changed_edit = None;
        }
        Ok(())
    }

    pub fn risk_context(&self, observation: u64) -> Option<(u64, bool)> {
        let Association::Link(number, "process", _) = self.recent.get(&observation)? else {
            return None;
        };
        let turn = self
            .turns
            .iter()
            .find(|t| t.number == *number && !t.missing_submit)?;
        Some((self.offset + turn.number, turn.restrictions.no_network))
    }

    pub fn flush_policy(&mut self, alerts: &mut alerts::Center) {
        let Some((turn, index)) = self.changed_edit.take() else {
            return;
        };
        let turn = &mut self.turns[turn];
        let tool = &mut turn.tools[index];
        if let (Some(id), Some(result)) = (tool.finding, tool.result) {
            alerts.edit_outcome(id, result);
        } else if tool.finding.is_none() {
            let agent = match turn.agent {
                Agent::Codex => "codex",
                Agent::Claude => "claude",
            };
            tool.finding = Some(alerts.add_edit(tool.at, agent, &tool.name));
        }
    }

    fn ingest(&mut self, e: Signal, latest: &Snapshot, at: i64, file: Option<Target>) {
        self.changed_edit = None;
        if self.mode == Mode::Off {
            return;
        }
        let session = |t: &&Turn| t.agent == e.agent && t.session == e.session;
        let process = latest
            .current
            .get(&e.parent)
            .filter(|p| e.agent.matches(p))
            .map(|p| (e.parent, p.clone()));
        let submitted = e.kind == Kind::UserPromptSubmit;
        // Capture may start halfway through a turn. A tool carrying both IDs
        // can anchor its own partial turn, but cannot supply prompt text.
        let known = e.turn.is_some() && self.turns.iter().filter(session).any(|t| t.key == e.turn);
        let partial = e.kind == Kind::PreToolUse
            && !known
            && e.turn.is_some()
            && e.tool
                .as_ref()
                .is_some_and(|name| !name.is_empty() && name.len() <= 128);
        if submitted || partial {
            if known {
                return;
            }
            let preview = if submitted && self.mode == Mode::Preview {
                e.preview.as_deref().and_then(excerpt)
            } else {
                None
            };
            self.serial += 1;
            let session_number = self
                .turns
                .iter()
                .find(session)
                .map_or(self.serial, |t| t.session_number);
            self.turns.push_front(Turn {
                number: self.serial,
                session_number,
                agent: e.agent,
                at,
                ended: None,
                restrictions: preview
                    .as_deref()
                    .filter(|_| !e.redacted)
                    .map(intent::parse)
                    .unwrap_or_default(),
                preview,
                redacted: submitted && e.redacted,
                missing_submit: partial,
                tools: VecDeque::new(),
                links: VecDeque::new(),
                alert_links: Vec::new(),
                alert_reasons: BTreeMap::new(),
                audit: Vec::new(),
                audit_dropped: None,
                alert_contexts: Vec::new(),
                session: e.session.clone(),
                key: e.turn.clone(),
                process: process.clone(),
                eligible: false,
            });
            self.turns.truncate(40);
            if submitted {
                return;
            }
        }
        // Missing IDs can only use a unique open turn, never the latest of
        // several overlapping prompts. A mismatched ID never falls back.
        let mut matches = self.turns.iter().enumerate().filter(|(_, t)| {
            session(t)
                && t.ended.is_none()
                && e.turn
                    .as_ref()
                    .is_none_or(|key| t.key.as_ref() == Some(key))
                && (e.turn.is_some() || (0..=CONTEXT_MS).contains(&at.saturating_sub(t.at)))
        });
        let Some((index, _)) = matches.next().filter(|_| matches.next().is_none()) else {
            self.unmatched += 1;
            return;
        };
        let turn = &mut self.turns[index];
        if turn.missing_submit && e.turn.is_none() {
            self.unmatched += 1;
            return;
        }
        if e.kind == Kind::Stop {
            turn.ended = Some(at);
            turn.eligible = false;
            return;
        }
        if let Some((i, existing)) = turn
            .tools
            .iter_mut()
            .enumerate()
            .find(|(_, t)| e.call.is_some() && t.call == e.call)
        {
            if existing.result.is_some() {
                return;
            }
            match e.kind {
                Kind::PostToolUse => existing.result = Some("returned"),
                Kind::PostToolUseFailure => existing.result = Some("failed"),
                _ => return,
            }
            existing.pending = false;
            if existing.finding.is_some() {
                self.changed_edit = Some((index, i));
            }
            return;
        }
        if e.kind != Kind::PreToolUse {
            self.unmatched += 1;
            return;
        }
        let Some(name) = e.tool.filter(|s| s.len() <= 128 && !s.is_empty()) else {
            return;
        };
        if process.is_some() && turn.process != process {
            for t in &mut turn.tools {
                t.pending = false;
            }
        }
        // A literal target rejected by FilePolicy must not produce an alert.
        // apply_patch can be recorded without extracting or storing its body.
        let conflict = turn.restrictions.read_only
            && e.turn.is_some()
            && process.is_some()
            && (e.path.is_none() || file.is_some())
            && matches!(
                name.as_str(),
                "Edit" | "Write" | "MultiEdit" | "apply_patch"
            );
        turn.tools.push_back(Tool {
            finding: None,
            pending: process.is_some() && (e.call.is_some() || file.is_some()),
            file,
            name,
            at,
            exact: e.turn.is_some(),
            result: None,
            call: e.call,
        });
        turn.eligible = true;
        if process.is_some() {
            turn.process = process
        }
        if turn.tools.len() > 32 {
            turn.tools.pop_front();
        }
        if conflict {
            self.changed_edit = Some((index, turn.tools.len() - 1));
        }
    }

    pub fn interrupt(&mut self) {
        self.recent.clear();
        for t in &mut self.turns {
            t.eligible = false;
            for tool in &mut t.tools {
                tool.pending = false;
            }
        }
    }

    // Replay IDs refer only to the already-filtered evidence in this run.
    // Even an exact tool ID is not proof that the tool opened a particular file.
    pub fn link(&mut self, at: i64, id: u64, root: u32, owner: &Process, path: Option<&str>) {
        let mut candidates = self
            .turns
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.candidate(at, root, owner).map(|(j, kind)| (i, j, kind)));
        let unique = candidates.next().filter(|_| candidates.next().is_none());
        // A literal target can distinguish two concurrent sessions in a shared
        // process. A path shared by multiple calls cannot corroborate either.
        let target = path.and_then(|path| {
            let mut matches =
                self.turns
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| t.eligible && t.same_process(root, owner))
                    .flat_map(|(i, t)| {
                        t.tools.iter().enumerate().filter_map(move |(j, tool)| {
                            tool.matches_path(at, path).then_some((i, j))
                        })
                    });
            matches.next().filter(|_| matches.next().is_none())
        });
        let Some((index, j, kind)) = target.map(|(i, j)| (i, j, "target")).or(unique) else {
            self.context(at, id, root, owner, false);
            return;
        };
        let turn = &mut self.turns[index];
        let basis = if turn.process.is_some() {
            "process"
        } else {
            "time"
        };
        let tool = &mut turn.tools[j];
        if target.is_some() {
            if let Some(file) = &mut tool.file {
                file.observation = Some(id);
            }
        }
        let reason = ToolReason {
            at: tool.at,
            name: tool.name.clone(),
            exact: tool.exact,
            kind,
        };
        turn.links.push_front((id, basis));
        turn.links.truncate(32);
        let number = turn.number;
        self.remember(id, Association::Link(number, basis, reason));
    }

    // Freeze candidates at the sample, before later hooks, stops, or PID
    // reuse can change them. An interruption invalidates evidence links, but
    // the same process may still have open turns worth showing for comparison.
    pub fn context(&mut self, at: i64, id: u64, root: u32, owner: &Process, baseline: bool) {
        let numbers: Vec<_> = self
            .turns
            .iter()
            .filter(|t| t.in_context(at, root, owner))
            .map(|t| t.number)
            .collect();
        if !numbers.is_empty() {
            self.remember(id, Association::Context { numbers, baseline });
        }
    }

    pub fn pin_baseline(&mut self, finding: u64, at: i64, root: u32, owner: &Process) {
        for turn in &mut self.turns {
            if turn.in_context(at, root, owner) {
                turn.alert_contexts.push((finding, 0, true));
            }
        }
    }

    fn remember(&mut self, id: u64, association: Association) {
        self.recent.insert(id, association);
        if self.recent.len() > replay::LIMIT {
            self.recent.pop_first();
        }
    }

    pub fn retain_alerts(&mut self, ids: &BTreeSet<u64>) {
        for turn in &mut self.turns {
            turn.alert_links.retain(|link| ids.contains(&link.0));
            turn.alert_reasons
                .retain(|id, _| turn.alert_links.iter().any(|link| link.2 == *id));
            turn.alert_contexts.retain(|link| ids.contains(&link.0));
        }
    }

    // The caller checks that the finding is still in the alert center.
    // Only its current pins or exact edit request can be reviewed. Audit
    // history, replay associations and candidate turns have different lifetimes.
    pub fn can_rate_link(&self, finding: u64, sample: usize) -> bool {
        if self.mode != Mode::Preview {
            return false;
        }
        let mut matches = self.turns.iter().flat_map(|turn| {
            let pins = turn
                .alert_links
                .iter()
                .filter(|link| link.0 == finding && link.1 == sample)
                .map(move |_| turn);
            let edits = turn
                .tools
                .iter()
                .filter(|tool| sample == 0 && tool.finding == Some(finding) && tool.exact)
                .map(move |_| turn);
            pins.chain(edits)
        });
        matches.next().is_some_and(|turn| {
            !turn.missing_submit
                && !turn.redacted
                && turn.preview.as_ref().is_some_and(|s| !s.trim().is_empty())
                && matches.next().is_none()
        })
    }

    pub fn audit(
        &mut self,
        finding: u64,
        sample: usize,
        kind: &'static str,
        risk: &'static str,
        event: &replay::Event,
    ) {
        let Some(Association::Link(number, basis, reason)) = self.recent.get(&event.id) else {
            return;
        };
        let Some(turn) = self.turns.iter_mut().find(|t| t.number == *number) else {
            return;
        };
        // A linked finding can refer back to an older file in a different turn.
        // Preserve the order and evidence of each observation independently.
        let row = Audit {
            finding,
            sample,
            observation: event.id,
            at: event.at,
            kind,
            resource: event.resource.clone(),
            chain: event.chain.clone(),
            basis,
            reason: reason.clone(),
            hint: event.hint,
            boundary: event.boundary,
            risk,
            high: matches!(risk, "high" | "critical"),
        };
        let index = turn.audit.partition_point(|a| a.order() > row.order());
        turn.audit.insert(index, row);
        if turn.audit.len() > AUDIT_PER_TURN {
            turn.discard_oldest();
        } else if self.turns.iter().map(|t| t.audit.len()).sum::<usize>() > AUDIT_TOTAL {
            if let Some(oldest) = self
                .turns
                .iter_mut()
                .filter(|t| !t.audit.is_empty())
                .min_by_key(|t| t.audit.last().map(Audit::order))
            {
                oldest.discard_oldest();
            }
        }
    }

    pub fn pin_alert(&mut self, finding: u64, sample: usize, observation: u64) {
        match self.recent.get(&observation) {
            Some(Association::Link(number, basis, reason)) => {
                if let Some(turn) = self.turns.iter_mut().find(|t| t.number == *number) {
                    turn.alert_links.push((finding, sample, observation, basis));
                    turn.alert_reasons.insert(observation, reason.clone());
                }
            }
            Some(Association::Context { numbers, baseline }) => {
                for turn in &mut self.turns {
                    if numbers.contains(&turn.number) {
                        turn.alert_contexts.push((finding, sample, *baseline));
                    }
                }
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn event(kind: &str, turn: Option<&str>) -> Signal {
        let mut e=parse(&json!({"hook_event_name":kind,"session_id":"s","prompt_id":turn,"prompt":"Check project","tool_name":"Read","tool_use_id":"call"}),Agent::Claude,true).unwrap();
        e.parent = 7;
        e
    }
    fn owner() -> Process {
        Process {
            executable: "/bin/claude".into(),
            parent: 1,
            started: "A".into(),
        }
    }

    fn source() -> Snapshot {
        let mut snapshot = Snapshot::default();
        snapshot.current.insert(7, owner());
        snapshot
    }
    fn prompt(tracker: &mut review::Tracker, key: &str, at: i64) {
        let tl = &mut tracker.view.prompts;
        tl.set(Mode::Preview);
        tl.ingest(event("UserPromptSubmit", Some(key)), &source(), at, None);
        tl.ingest(event("PreToolUse", Some(key)), &source(), at, None);
    }
    fn report(tracker: &review::Tracker) -> serde_json::Value {
        serde_json::to_value(&tracker.view).unwrap()
    }

    fn send_policy_hook(
        tl: &mut Timeline,
        alerts: &mut alerts::Center,
        signal: Signal,
        monitored: bool,
    ) {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let bytes = serde_json::to_vec(&signal).unwrap();
        client
            .write_all(&(bytes.len() as u16).to_be_bytes())
            .unwrap();
        client.write_all(&bytes).unwrap();
        let rules = serde_json::from_value(json!({"files":["/work/skip"]})).unwrap();
        let targets = if monitored {
            BTreeSet::from([owner().executable])
        } else {
            BTreeSet::new()
        };
        tl.receive(
            &mut server,
            &source(),
            FilePolicy {
                rules: &rules,
                monitored: &targets,
                sensitive: &[],
                trust: None,
            },
        )
        .unwrap();
        tl.flush_policy(alerts);
    }

    #[test]
    fn exact_edit_conflicts_are_bounded_to_one_alert_per_request_with_an_independent_outcome() {
        for name in ["Edit", "Write", "MultiEdit", "apply_patch"] {
            let mut tl = Timeline::default();
            let mut alerts = alerts::Center::default();
            tl.set(Mode::Preview);
            let mut submit = event("UserPromptSubmit", Some("a"));
            submit.preview = Some("检查登录页，只读".into());
            send_policy_hook(&mut tl, &mut alerts, submit, true);
            for kind in ["PreToolUse", "PreToolUse", "PostToolUseFailure"] {
                let mut signal = event(kind, Some("a"));
                signal.tool = Some(name.into());
                if name != "apply_patch" {
                    signal.path = Some("/work/test-path".into());
                }
                send_policy_hook(&mut tl, &mut alerts, signal, true);
                tl.flush_policy(&mut alerts);
            }
            let data = serde_json::to_value(&alerts).unwrap();
            let items = data["items"].as_array().unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["outcome"], "failed");
            assert_eq!(items[0]["tool"], name);
            assert_eq!(items[0]["risk"], "high");
            assert_eq!(
                items[0]["id"],
                serde_json::to_value(&tl).unwrap()["turns"][0]["tools"][0]["finding"]
            );
            let id = items[0]["id"].as_u64().unwrap();
            assert!(tl.can_rate_link(id, 0));
            assert!(!tl.can_rate_link(id, 1));
            tl.turns[0].tools[0].exact = false;
            assert!(!tl.can_rate_link(id, 0));
            for private in [
                "登录页",
                "test-path",
                &fingerprint("a"),
                &fingerprint("call"),
            ] {
                assert!(!data.to_string().contains(private));
            }
            tl.set(Mode::Off);
            tl.set(Mode::Preview);
            assert!(tl.turns.is_empty());
        }
    }

    #[test]
    fn estimated_unmonitored_redacted_and_excluded_edit_requests_do_not_escalate() {
        for case in [
            "session",
            "missing",
            "metadata",
            "unmonitored",
            "excluded",
            "unseen",
            "redacted",
            "truncated",
            "qualified",
        ] {
            let mut tl = Timeline::default();
            let mut alerts = alerts::Center::default();
            tl.set(if case == "metadata" {
                Mode::Metadata
            } else {
                Mode::Preview
            });
            let mut submit = event("UserPromptSubmit", Some("a"));
            submit.preview = Some(match case {
                "truncated" => format!("Read only. {}", "inspect ".repeat(30)),
                "qualified" => "Read only, except for tests".into(),
                _ => "Read only".into(),
            });
            submit.redacted = case == "redacted";
            if case != "missing" {
                send_policy_hook(&mut tl, &mut alerts, submit, true);
            }
            let mut tool = event("PreToolUse", (case != "session").then_some("a"));
            tool.tool = Some("Edit".into());
            tool.path = Some(
                if case == "excluded" {
                    "/work/skip"
                } else {
                    "/work/other"
                }
                .into(),
            );
            if case == "unseen" {
                tool.parent = 117;
            }
            send_policy_hook(&mut tl, &mut alerts, tool, case != "unmonitored");
            assert_eq!(serde_json::to_value(&alerts).unwrap()["total"], 0, "{case}");
        }
    }

    #[test]
    fn risk_context_requires_a_process_link_to_a_submitted_turn() {
        for case in [
            "preview",
            "redacted",
            "metadata",
            "timing",
            "partial",
            "candidate",
        ] {
            let mut tl = Timeline::default();
            tl.set(if case == "metadata" {
                Mode::Metadata
            } else {
                Mode::Preview
            });
            let process = if case == "timing" {
                Snapshot::default()
            } else {
                source()
            };
            let mut submit = event("UserPromptSubmit", Some("a"));
            submit.preview = Some("Do not use the network".into());
            submit.redacted = case == "redacted";
            if case != "partial" {
                tl.ingest(submit, &process, 1, None);
            }
            if case != "candidate" {
                tl.ingest(event("PreToolUse", Some("a")), &process, 2, None);
            }
            tl.link(3, 1, 7, &owner(), None);
            assert_eq!(
                tl.risk_context(1),
                match case {
                    "preview" => Some((1, true)),
                    "redacted" | "metadata" => Some((1, false)),
                    _ => None,
                },
                "{case}"
            );
            tl.interrupt();
            assert_eq!(tl.risk_context(1), None);
        }
    }

    #[test]
    fn rating_requires_one_current_pin_and_a_visible_submitted_prompt() {
        let mut tl = Timeline::default();
        tl.set(Mode::Preview);
        tl.ingest(event("UserPromptSubmit", Some("A")), &source(), 1, None);
        tl.ingest(event("PreToolUse", Some("A")), &source(), 2, None);
        tl.link(3, 10, 7, &owner(), None);
        tl.turns[0].alert_contexts.push((7, 0, false));
        tl.pin_alert(7, 1, 10);
        assert!(tl.can_rate_link(7, 1));
        assert!(!tl.can_rate_link(7, 0));
        assert!(!tl.can_rate_link(8, 1));
        tl.turns[0].redacted = true;
        assert!(!tl.can_rate_link(7, 1));
        tl.turns[0].redacted = false;
        tl.turns[0].missing_submit = true;
        assert!(!tl.can_rate_link(7, 1));
        tl.turns[0].missing_submit = false;
        tl.turns[0].preview = Some("   ".into());
        assert!(!tl.can_rate_link(7, 1));
        tl.turns[0].preview = Some("Check project".into());
        assert!(tl.can_rate_link(7, 1));
        tl.retain_alerts(&BTreeSet::new());
        assert!(!tl.can_rate_link(7, 1));
        tl.pin_alert(8, 0, 10);
        assert!(tl.can_rate_link(8, 0));
        tl.pin_alert(9, 1, 10);
        tl.pin_alert(9, 1, 10);
        assert!(!tl.can_rate_link(9, 1));
        tl.set(Mode::Metadata);
        assert!(!tl.can_rate_link(8, 0));
        tl.set(Mode::Preview);
        assert!(!tl.can_rate_link(8, 0));
    }

    #[test]
    fn alert_explanation_uses_the_original_request_even_after_new_tools_arrive() {
        let mut tl = Timeline::default();
        tl.set(Mode::Preview);
        tl.ingest(event("UserPromptSubmit", Some("A")), &source(), 1, None);
        let mut first = event("PreToolUse", Some("A"));
        first.tool = Some("Bash".into());
        tl.ingest(first, &source(), 2, None);
        let mut later = event("PreToolUse", Some("A"));
        later.call = Some(fingerprint("later"));
        tl.ingest(later, &source(), 3, None);
        tl.link(4, 10, 7, &owner(), None);
        let mut later = event("PostToolUse", Some("A"));
        later.call = Some(fingerprint("later"));
        tl.ingest(later, &source(), 5, None);
        tl.link(25_000, 11, 7, &owner(), None);
        // Returning before a later alert is pinned must not change its basis.
        tl.ingest(event("PostToolUse", Some("A")), &source(), 25_001, None);
        tl.pin_alert(7, 0, 10);
        tl.pin_alert(8, 0, 11);
        let reasons = &serde_json::to_value(&tl).unwrap()["turns"][0]["alert_reasons"];
        assert_eq!(
            reasons["10"],
            json!({"at":3,"name":"Read","exact":true,"kind":"recent"})
        );
        assert_eq!(
            reasons["11"],
            json!({"at":2,"name":"Bash","exact":true,"kind":"outstanding"})
        );
        assert!(!reasons.to_string().contains(&fingerprint("later")));
        tl.retain_alerts(&BTreeSet::from([8]));
        let data = serde_json::to_value(&tl).unwrap();
        assert!(data["turns"][0]["alert_reasons"].get("10").is_none());
        assert!(data["turns"][0]["alert_reasons"]["11"].is_object());
    }

    #[test]
    fn tool_only_turn_requires_an_id_and_never_invents_a_preview() {
        let mut tl = Timeline::default();
        tl.set(Mode::Preview);
        tl.ingest(event("PreToolUse", None), &source(), 1, None);
        tl.ingest(event("PostToolUse", Some("A")), &source(), 2, None);
        assert!(tl.turns.is_empty());
        tl.ingest(event("PreToolUse", Some("A")), &source(), 3, None);
        tl.ingest(event("PostToolUse", Some("A")), &source(), 4, None);
        tl.link(5, 1, 7, &owner(), None);
        tl.pin_alert(7, 0, 1);
        tl.ingest(event("Stop", Some("A")), &source(), 6, None);
        tl.ingest(event("PreToolUse", Some("A")), &source(), 7, None);
        let data = serde_json::to_value(&tl).unwrap();
        let turn = &data["turns"][0];
        assert_eq!(data["turns"].as_array().unwrap().len(), 1);
        assert_eq!(turn["missing_submit"], true);
        assert_eq!(tl.status()["count"], 0);
        assert!(turn["preview"].is_null());
        assert_eq!(turn["tools"][0]["result"], "returned");
        assert_eq!(turn["ended"], 6);
        assert_eq!(turn["alert_links"], json!([[7, 0, 1, "process"]]));
        assert_eq!(data["unmatched"], 3);
        assert!(!data.to_string().contains(&fingerprint("A")));
    }

    #[test]
    fn outstanding_calls_allow_late_samples_only_for_the_same_process() {
        for end in [
            None,
            Some("PostToolUse"),
            Some("PostToolUseFailure"),
            Some("Stop"),
        ] {
            let mut tl = Timeline::default();
            tl.set(Mode::Metadata);
            tl.ingest(event("UserPromptSubmit", Some("A")), &source(), 1, None);
            tl.ingest(event("PreToolUse", Some("A")), &source(), 2, None);
            if let Some(kind) = end {
                tl.ingest(event(kind, Some("A")), &source(), 3, None);
            }
            tl.link(30_000, 1, 8, &owner(), None);
            tl.link(
                30_001,
                2,
                7,
                &Process {
                    started: "new".into(),
                    ..owner()
                },
                None,
            );
            tl.link(30_002, 3, 7, &owner(), None);
            tl.link(901_000, 4, 7, &owner(), None);
            if end.is_none() {
                assert_eq!(tl.turns[0].links, [(3, "process")]);
            } else {
                assert!(tl.turns[0].links.is_empty());
            }
        }
        for parent in [source(), Snapshot::default()] {
            let mut tl = Timeline::default();
            tl.set(Mode::Metadata);
            tl.ingest(event("UserPromptSubmit", Some("A")), &parent, 1, None);
            let mut request = event("PreToolUse", Some("A"));
            if !parent.current.is_empty() {
                request.call = None;
            }
            tl.ingest(request, &parent, 2, None);
            tl.link(20_000, 1, 7, &owner(), None);
            assert!(tl.turns[0].links.is_empty());
        }
    }

    #[test]
    fn one_literal_path_can_disambiguate_overlapping_requests() {
        let mut tl = Timeline::default();
        tl.set(Mode::Preview);
        for key in ["A", "B"] {
            tl.ingest(event("UserPromptSubmit", Some(key)), &source(), 1, None);
            tl.ingest(
                event("PreToolUse", Some(key)),
                &source(),
                2,
                Some(Target {
                    path: format!("/work/{key}"),
                    sensitive: false,
                    observation: None,
                }),
            );
        }
        tl.link(4, 1, 7, &owner(), Some("/work/C"));
        tl.link(5, 2, 7, &owner(), Some("/work/A"));
        tl.pin_alert(1, 0, 2);
        let data = serde_json::to_value(&tl).unwrap();
        assert_eq!(data["turns"][1]["alert_reasons"]["2"]["kind"], "target");
        assert!(tl.turns[0].links.is_empty());
        assert_eq!(tl.turns[1].links, [(2, "process")]);
        assert_eq!(
            tl.turns[1].tools[0].file.as_ref().unwrap().observation,
            Some(2)
        );
        tl.turns[0].tools[0].file.as_mut().unwrap().path = "/work/A".into();
        tl.link(6, 3, 7, &owner(), Some("/work/A"));
        assert_eq!(tl.turns[1].links.len(), 1);
        assert!(tl.turns[0].links.is_empty());
    }

    #[test]
    fn context_survives_a_gap_without_becoming_an_evidence_link() {
        let targets = BTreeSet::from([owner().executable]);
        let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
        tracker.observe(&source(), &targets, 1, None);
        prompt(&mut tracker, "A", 2);
        tracker.observe(&source(), &targets, 3, None);
        let mut files = source();
        files.files.insert((7, "/work/.env".into()));
        tracker.observe(&files, &targets, 4, Some(&source()));
        prompt(&mut tracker, "B", 5);
        let data = report(&tracker);
        let turns = &data["prompts"]["turns"];
        assert_eq!(turns[1]["alert_contexts"], json!([[1, 0, false]]));
        assert!(turns[1].get("alert_links").is_none());
        assert!(turns[0].get("alert_contexts").is_none());
        let mut next = source();
        next.files.insert((7, "/work/.env.local".into()));
        tracker.observe(&next, &targets, 6, Some(&files));
        let data = report(&tracker);
        let turns = &data["prompts"]["turns"];
        // The unassigned first observation stays separate from B's linked one.
        assert_eq!(turns[1]["alert_contexts"], json!([[1, 0, false]]));
        assert!(turns[1].get("alert_links").is_none());
        assert_eq!(turns[0]["alert_links"], json!([[2, 0, 2, "process"]]));
    }

    #[test]
    fn context_is_frozen_per_observation_and_rejects_stale_or_different_processes() {
        let mut tl = Timeline::default();
        tl.set(Mode::Preview);
        tl.ingest(event("UserPromptSubmit", Some("A")), &source(), 10, None);
        tl.link(9, 1, 7, &owner(), None);
        tl.link(11, 2, 8, &owner(), None);
        tl.link(
            12,
            3,
            7,
            &Process {
                started: "new".into(),
                ..owner()
            },
            None,
        );
        tl.link(13, 4, 7, &owner(), None);
        tl.link(901_000, 5, 7, &owner(), None);
        tl.ingest(event("Stop", Some("A")), &source(), 15, None);
        tl.link(16, 6, 7, &owner(), None);
        for id in 1..=6 {
            tl.pin_alert(id, 0, id);
        }
        let data = serde_json::to_value(&tl).unwrap();
        assert_eq!(data["turns"][0]["alert_contexts"], json!([[4, 0, false]]));
        assert!(tl.turns[0].links.is_empty());
        tl.set(Mode::Off);
        assert!(tl.turns.is_empty());
    }

    #[test]
    fn audit_separates_targets_before_same_sample_grouping() {
        let workspace = tempfile::tempdir().unwrap();
        let mut tracker =
            review::Tracker::new(vec![workspace.path().into()], None, vec![]).unwrap();
        let targets = BTreeSet::from([owner().executable]);
        tracker.observe(&source(), &targets, 1, None);
        tracker.view.task = Some(scope::Task::new("/other".into(), 1));
        let tl = &mut tracker.view.prompts;
        tl.set(Mode::Preview);
        let mut files = source();
        for key in ["A", "B"] {
            let path = format!("/outside/{key}");
            files.files.insert((7, path.clone()));
            tl.ingest(event("UserPromptSubmit", Some(key)), &source(), 2, None);
            tl.ingest(
                event("PreToolUse", Some(key)),
                &source(),
                3,
                Some(Target {
                    path,
                    sensitive: false,
                    observation: None,
                }),
            );
        }
        files.files.insert((7, "/outside/unknown".into()));
        tracker.observe(&files, &targets, 4, Some(&source()));
        let data = report(&tracker);
        assert_eq!(data["alerts"]["items"][0]["count"], 3);
        for (index, key, id) in [(1, "A", 1), (0, "B", 2)] {
            let turn = &data["prompts"]["turns"][index];
            assert_eq!(
                turn["audit"],
                json!([{
                    "finding":id, "sample":0, "observation":id, "at":4, "kind":"outside",
                    "resource":format!("/outside/{key}"), "chain":[["claude",7]],
                    "basis":"process", "reason":{"at":3,"name":"Read","exact":true,"kind":"target"},
                    "boundary":"outside", "high":false, "risk":"medium"
                }])
            );
            assert!(turn.get("alert_links").is_none());
            assert_eq!(turn["alert_contexts"], json!([[3, 0, false]]));
        }
    }

    #[test]
    fn audit_counts_rows_evicted_per_turn_and_across_turns() {
        let mut tracker = review::Tracker::new(vec![], None, vec!["/protected".into()]).unwrap();
        let targets = BTreeSet::from([owner().executable]);
        let mut previous = source();
        tracker.observe(&previous, &targets, 0, None);
        for i in 0..=AUDIT_TOTAL / AUDIT_PER_TURN {
            let key = i.to_string();
            let at = 1 + 3 * i as i64;
            prompt(&mut tracker, &key, at);
            let mut next = source();
            next.files
                .extend((0..=AUDIT_PER_TURN).map(|j| (7, format!("/protected/{i}/{j:03}"))));
            tracker.observe(&next, &targets, at + 1, Some(&previous));
            tracker
                .view
                .prompts
                .ingest(event("Stop", Some(&key)), &next, at + 2, None);
            previous = next;
        }
        let turns = &tracker.view.prompts.turns;
        assert_eq!(
            turns.iter().map(|t| t.audit.len()).sum::<usize>(),
            AUDIT_TOTAL
        );
        let oldest = turns.back().unwrap();
        assert!(oldest.audit.is_empty());
        assert_eq!(oldest.audit_dropped, Some(AUDIT_PER_TURN as u64 + 1));
        for turn in turns.iter().take(turns.len() - 1) {
            assert_eq!(turn.audit.len(), AUDIT_PER_TURN);
            assert_eq!(turn.audit_dropped, Some(1));
            assert!(turn
                .audit
                .windows(2)
                .all(|w| w[0].observation > w[1].observation));
        }
    }

    #[test]
    fn sensitive_alerts_keep_original_links_across_replay_eviction_and_new_turns() {
        let targets = BTreeSet::from([owner().executable]);
        let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
        tracker.observe(&source(), &targets, 1, None);
        prompt(&mut tracker, "A", 2);
        let mut files = source();
        files.files.insert((7, "/work/.env".into()));
        files
            .files
            .extend((0..60).map(|i| (7, format!("/work/z{i}"))));
        tracker.observe(&files, &targets, 3, Some(&source()));
        let data = report(&tracker);
        assert_eq!(
            data["prompts"]["turns"][0]["links"]
                .as_array()
                .unwrap()
                .len(),
            32
        );
        let expected = json!([[1, 0, 1, "process"]]);
        assert_eq!(data["prompts"]["turns"][0]["alert_links"], expected);
        let original = &data["prompts"]["turns"][0]["audit"];
        assert_eq!(original[0]["finding"], 1);
        assert_eq!(original[0]["resource"], "/work/.env");
        assert!(original[0]["hint"].is_string());

        let mut busy = source();
        busy.files
            .extend((0..520).map(|i| (7, format!("/work/x{i}"))));
        tracker.observe(&busy, &targets, 4, Some(&files));
        let data = report(&tracker);
        assert_ne!(data["replay"]["events"][0]["id"], 1);
        assert_eq!(data["prompts"]["turns"][0]["alert_links"], expected);

        tracker
            .view
            .prompts
            .ingest(event("Stop", Some("A")), &busy, 5, None);
        prompt(&mut tracker, "B", 6);
        let mut next = source();
        next.files.insert((7, "/work/.env.local".into()));
        tracker.observe(&next, &targets, 7, Some(&busy));
        let data = report(&tracker);
        assert_eq!(data["alerts"]["items"][0]["count"], 1);
        assert_eq!(data["alerts"]["items"][1]["count"], 1);
        assert_eq!(
            data["prompts"]["turns"][0]["alert_links"],
            json!([[2, 0, 582, "process"]])
        );
        assert_eq!(data["prompts"]["turns"][1]["alert_links"], expected);
        assert_eq!(data["prompts"]["turns"][1]["audit"], *original);
        let recent = &data["prompts"]["turns"][0]["audit"];
        assert_eq!(recent.as_array().unwrap().len(), 1);
        assert_eq!(recent[0]["resource"], "/work/.env.local");
        tracker.view.prompts.set(Mode::Off);
        assert_eq!(report(&tracker)["prompts"]["turns"], json!([]));
        prompt(&mut tracker, "C", 8);
        tracker.observe(&next, &targets, 9, Some(&next));
        assert!(report(&tracker)["prompts"]["turns"][0]
            .get("alert_links")
            .is_none());
        assert!(report(&tracker)["prompts"]["turns"][0]
            .get("audit")
            .is_none());
    }

    #[test]
    fn sensitive_reopen_is_distinct_for_each_linked_turn_including_after_mode_change() {
        let targets = BTreeSet::from([owner().executable]);
        let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
        tracker.observe(&source(), &targets, 1, None);
        let mut opened = source();
        opened.files.insert((7, "/work/.env".into()));
        for (key, at) in [("A", 2), ("B", 6), ("C", 10)] {
            if key == "C" {
                tracker.view.prompts.set(Mode::Off);
            }
            prompt(&mut tracker, key, at);
            tracker.observe(&opened, &targets, at + 1, Some(&source()));
            tracker
                .view
                .prompts
                .ingest(event("Stop", Some(key)), &opened, at + 2, None);
            tracker.observe(&source(), &targets, at + 3, Some(&opened));
        }
        let data = report(&tracker);
        let rows = data["alerts"]["items"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows
            .iter()
            .all(|r| r["count"] == 1 && r["kind"] == "sensitive"));
        let turn = &data["prompts"]["turns"][0];
        assert_eq!(turn["number"], 1);
        assert_eq!(turn["alert_links"][0][0], rows[0]["id"]);
    }

    #[test]
    fn previously_known_peer_still_conflicts_with_a_no_network_instruction() {
        let targets = BTreeSet::from([owner().executable]);
        let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
        let mut peer = source();
        peer.peers.insert((7, "192.0.2.1:443".into()));
        tracker.observe(&peer, &targets, 1, None);
        tracker.observe(&source(), &targets, 2, Some(&peer));
        let tl = &mut tracker.view.prompts;
        tl.set(Mode::Preview);
        let mut submit = event("UserPromptSubmit", Some("A"));
        submit.preview = Some("检查依赖，不要联网".into());
        tl.ingest(submit, &source(), 3, None);
        tl.ingest(event("PreToolUse", Some("A")), &source(), 4, None);
        tracker.observe(&peer, &targets, 5, Some(&source()));
        let data = report(&tracker);
        let rows = data["alerts"]["items"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let finding = &rows[0];
        assert_eq!(finding["kind"], "peer");
        assert_eq!(finding["risk"], "high");
        assert_eq!(finding["reason"], "no-network");
        let turn = &data["prompts"]["turns"][0];
        assert_eq!(turn["alert_links"][0][0], finding["id"]);
        assert_eq!(turn["audit"][0]["risk"], "high");
    }

    #[test]
    fn alert_links_separate_file_and_peer_turns() {
        let targets = BTreeSet::from([owner().executable]);
        let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
        tracker.observe(&source(), &targets, 1, None);
        prompt(&mut tracker, "A", 2);
        let mut files = source();
        files.files.insert((7, "/work/.env".into()));
        tracker.observe(&files, &targets, 3, Some(&source()));
        tracker
            .view
            .prompts
            .ingest(event("Stop", Some("A")), &files, 4, None);
        prompt(&mut tracker, "B", 5);
        let mut peer = source();
        peer.peers.insert((7, "192.0.2.1:443".into()));
        tracker.observe(&peer, &targets, 2016, Some(&files));
        let data = report(&tracker);
        let linked = data["alerts"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["kind"] == "linked")
            .unwrap()["id"]
            .as_u64()
            .unwrap();
        let turns = &data["prompts"]["turns"];
        assert!(turns[1]["alert_links"]
            .as_array()
            .unwrap()
            .contains(&json!([linked, 0, 1, "process"])));
        assert!(turns[0]["alert_links"]
            .as_array()
            .unwrap()
            .contains(&json!([linked, 1, 2, "process"])));
        for (i, sample, at, path) in [(1, 0, 3, "/work/.env"), (0, 1, 2016, "192.0.2.1:443")] {
            let rows = turns[i]["audit"].as_array().unwrap();
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().all(|r| r["at"] == at && r["resource"] == path));
            let row = rows.iter().find(|r| r["finding"] == linked).unwrap();
            assert_eq!(row["kind"], "linked");
            assert_eq!(row["sample"], sample);
            assert_eq!(row["observation"], sample + 1);
        }
    }

    #[test]
    fn baseline_discoveries_freeze_context_without_creating_replay_events() {
        let workspace = tempfile::tempdir().unwrap();
        let mut tracker =
            review::Tracker::new(vec![workspace.path().into()], None, vec![]).unwrap();
        let targets = BTreeSet::from([owner().executable]);
        tracker.observe(&source(), &targets, 1, None);
        prompt(&mut tracker, "A", 2);
        let mut sample = source();
        sample.current.insert(
            8,
            Process {
                parent: 7,
                started: "child".into(),
                executable: "/bin/tool".into(),
            },
        );
        sample.files.insert((8, "/outside/project.txt".into()));
        sample.peers.insert((8, "192.0.2.1:443".into()));
        tracker.observe(&sample, &targets, 3, None);
        prompt(&mut tracker, "B", 4);
        tracker.observe(&sample, &targets, 5, Some(&sample));
        let data = report(&tracker);
        let turns = &data["prompts"]["turns"];
        assert_eq!(data["replay"]["events"], json!([]));
        assert_eq!(
            turns[1]["alert_contexts"],
            json!([[2, 0, true], [1, 0, true]])
        );
        assert!(turns[1].get("alert_links").is_none());
        assert!(turns[0].get("alert_contexts").is_none());
        for finding in data["alerts"]["items"].as_array().unwrap() {
            assert_eq!(finding["baseline"], true);
        }
    }

    #[test]
    fn alert_links_reject_baselines_and_ambiguous_hooks() {
        let targets = BTreeSet::from([owner().executable]);
        for baseline in [false, true] {
            let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
            let empty = source();
            tracker.observe(&empty, &targets, 1, None);
            prompt(&mut tracker, "A", 2);
            if !baseline {
                prompt(&mut tracker, "B", 2);
            }
            let mut files = source();
            files.files.insert((7, "/work/.env".into()));
            tracker.observe(&files, &targets, 3, (!baseline).then_some(&empty));
            let data = report(&tracker);
            assert_eq!(data["alerts"]["items"][0]["kind"], "sensitive");
            assert_eq!(data["alerts"]["items"][0]["baseline"] == true, baseline);
            let turns = data["prompts"]["turns"].as_array().unwrap();
            assert_eq!(turns.len(), if baseline { 1 } else { 2 });
            for turn in turns {
                assert_eq!(turn["alert_contexts"], json!([[1, 0, baseline]]));
                assert!(turn.get("audit").is_none());
            }
            assert!(data["prompts"]["turns"]
                .as_array()
                .unwrap()
                .iter()
                .all(|t| t.get("alert_links").is_none()));
        }
    }

    #[test]
    fn alert_links_pin_repeat_trigger_before_noisy_file_activity() {
        let targets = BTreeSet::from([owner().executable]);
        let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
        let mut previous = source();
        tracker.observe(&previous, &targets, 0, None);
        prompt(&mut tracker, "A", 1);
        for tick in 1..=3 {
            let mut next = source();
            for child in 1..=2 {
                next.current.insert(
                    tick * 10 + child,
                    Process {
                        executable: "/bin/tool".into(),
                        parent: 7,
                        started: "start".into(),
                    },
                );
            }
            if tick == 3 {
                next.files
                    .extend((0..50).map(|i| (7, format!("/work/{i}"))));
            }
            tracker.observe(&next, &targets, i64::from(tick) * 1000, Some(&previous));
            previous = next;
        }
        let data = report(&tracker);
        assert_eq!(data["alerts"]["items"][0]["kind"], "repeat");
        assert_eq!(data["prompts"]["turns"][0]["audit"][0]["kind"], "repeat");
        assert_eq!(
            data["prompts"]["turns"][0]["alert_links"],
            json!([[1, 0, 6, "process"]])
        );
    }

    #[test]
    fn concurrent_turns_do_not_absorb_ambiguous_files_or_session_only_hooks() {
        let mut tl = Timeline::default();
        tl.set(Mode::Metadata);
        let mut latest = Snapshot::default();
        latest.current.insert(7, owner());
        for key in ["A", "B"] {
            tl.ingest(event("UserPromptSubmit", Some(key)), &latest, 1, None);
            tl.ingest(event("PreToolUse", Some(key)), &latest, 2, None);
        }
        tl.ingest(event("PostToolUse", None), &latest, 3, None);
        tl.ingest(event("Stop", Some("C")), &latest, 3, None);
        assert_eq!(tl.unmatched, 2);
        tl.link(5, 11, 7, &owner(), None);
        assert!(tl
            .turns
            .iter()
            .all(|t| t.links.is_empty() && t.preview.is_none()));
        tl.ingest(event("Stop", Some("A")), &latest, 6, None);
        tl.ingest(event("PostToolUseFailure", Some("B")), &latest, 6, None);
        assert_eq!(tl.turns[0].tools[0].result, Some("failed"));
        tl.link(7, 12, 8, &owner(), None);
        tl.link(
            8,
            13,
            7,
            &Process {
                started: "B".into(),
                ..owner()
            },
            None,
        );
        tl.link(9, 14, 7, &owner(), None);
        tl.link(11_000, 15, 7, &owner(), None);
        assert_eq!(tl.turns[0].links, [(14, "process")]);
        assert_eq!(tl.turns[0].session_number, tl.turns[1].session_number);
    }

    #[test]
    fn missing_turn_id_is_labelled_and_gaps_break_candidates() {
        let mut tl = Timeline::default();
        tl.set(Mode::Metadata);
        let latest = Snapshot::default();
        tl.ingest(event("UserPromptSubmit", None), &latest, 1, None);
        tl.ingest(event("PreToolUse", None), &latest, 2, None);
        tl.link(3, 1, 7, &owner(), None);
        tl.pin_alert(1, 0, 1);
        tl.interrupt();
        // A gap invalidates future joins but keeps already pinned evidence.
        tl.pin_alert(2, 0, 1);
        assert_eq!(tl.turns[0].alert_links, [(1, 0, 1, "time")]);
        tl.link(4, 2, 7, &owner(), None);
        assert!(!tl.turns[0].tools[0].exact);
        assert_eq!(tl.turns[0].links, [(1, "time")]);
    }

    #[test]
    fn bounded_preview_and_retention() {
        for input in [
            "password: abc",
            "密钥 abc",
            "https://host",
            "prefix Bearer sample",
            "demo@sample.invalid",
        ] {
            assert!(excerpt(input).is_none());
        }
        assert_eq!(excerpt(&"试".repeat(300)).unwrap().chars().count(), 161);
        let mut tl = Timeline::default();
        tl.set(Mode::Preview);
        for i in 0..55 {
            tl.ingest(
                event("UserPromptSubmit", Some(&i.to_string())),
                &Snapshot::default(),
                i,
                None,
            );
        }
        assert_eq!(tl.turns.len(), 40);
        tl.set(Mode::Metadata);
        assert!(tl.turns.is_empty());
    }
    #[test]
    fn extract_only_literal_file_targets_in_preview() {
        let mut input = json!({"session_id":"s", "hook_event_name":"PreToolUse", "cwd":"/work",
            "tool_name":"Write","tool_input":{"file_path":"./theme.css","content":"private-body"},
            "tool_response":"private-output"});
        let signal = |raw: &serde_json::Value, preview| parse(raw, Agent::Codex, preview).unwrap();
        assert!(signal(&input, false).path.is_none());
        let event = signal(&input, true);
        assert_eq!(event.path.as_deref(), Some("/work/theme.css"));
        assert!(!serde_json::to_string(&event).unwrap().contains("private"));
        input["tool_name"] = json!("Bash");
        for cmd in [
            "cat a b",
            "cat $HOME/a",
            "cat a|ls",
            "cat a\nls",
            "cat -- -",
            "cat ../x",
            "cat *.cfg",
            "cat https://x",
            "cat $(pwd)",
            "cat 'a' 'b'",
            "echo theme.css",
            "cat --help",
        ] {
            input["tool_input"] = json!({"command":cmd});
            assert!(signal(&input, true).path.is_none(), "{cmd}");
        }
        input["tool_input"] = json!({"command":"/bin/cat -- 'theme light.css'"});
        assert_eq!(
            signal(&input, true).path.as_deref(),
            Some("/work/theme light.css")
        );
        input["hook_event_name"] = json!("PostToolUse");
        assert!(signal(&input, true).path.is_none());
    }

    #[test]
    fn target_requires_monitored_parent_and_respects_exclusions() {
        let mut e = event("PreToolUse", Some("A"));
        e.path = Some("/work/theme.css".into());
        let mut snapshot = Snapshot::default();
        let rules: FileAllowlist = serde_json::from_value(
            json!({"agents":[{"executable":"other","paths":["/work/*.txt"]}]}),
        )
        .unwrap();
        let mut controls = trust::Controls {
            port: 0,
            nonce: String::new(),
            rules: BTreeMap::new(),
            expected: BTreeMap::new(),
        };
        controls
            .rules
            .insert(trust::exact("/bin/claude", "/work/trusted.css").unwrap(), 1);
        let policy = FilePolicy {
            rules: &rules,
            monitored: &BTreeSet::from([owner().executable]),
            trust: Some(&controls),
            sensitive: &[PathBuf::from("/work/theme.css")],
        };
        assert!(policy.target(&e, &snapshot).is_none());
        snapshot.current.insert(7, owner());
        assert!(policy.target(&e, &snapshot).unwrap().sensitive);
        for path in [
            "/work/a.txt",
            "/work/trusted.css",
            "relative",
            "/work/../escape",
        ] {
            e.path = Some(path.into());
            assert!(policy.target(&e, &snapshot).is_none());
        }
    }

    #[test]
    fn corroboration_requires_one_open_call_same_process_and_same_path() {
        let mut tl = Timeline::default();
        tl.set(Mode::Preview);
        let mut snapshot = Snapshot::default();
        snapshot.current.insert(7, owner());
        tl.ingest(event("UserPromptSubmit", Some("A")), &snapshot, 1, None);
        let path = "/work/theme.css";
        let start = |tl: &mut Timeline, call: &str, at| {
            let mut e = event("PreToolUse", Some("A"));
            e.call = Some(fingerprint(call));
            tl.ingest(
                e,
                &snapshot,
                at,
                Some(Target {
                    path: path.into(),
                    sensitive: true,
                    observation: None,
                }),
            );
        };
        start(&mut tl, "call", 2);
        tl.link(3, 1, 7, &owner(), Some("/work/unrelated"));
        tl.link(3, 2, 8, &owner(), Some(path));
        tl.link(3, 3, 7, &owner(), None);
        tl.link(3, 4, 7, &owner(), Some(path));
        tl.ingest(event("PostToolUse", Some("A")), &snapshot, 4, None);
        tl.link(5, 5, 7, &owner(), Some(path));
        start(&mut tl, "B", 6);
        start(&mut tl, "C", 7);
        tl.link(8, 6, 7, &owner(), Some(path));
        let ids: Vec<_> = tl.turns[0]
            .tools
            .iter()
            .map(|t| t.file.as_ref().unwrap().observation)
            .collect();
        assert_eq!(ids, [Some(4), None, None]);
        tl.set(Mode::Metadata);
        assert!(!serde_json::to_string(&tl).unwrap().contains(path));
    }
}
