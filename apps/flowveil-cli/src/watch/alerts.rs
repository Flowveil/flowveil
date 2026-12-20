// Licensed under the Apache License, Version 2.0.

// Findings are small, bounded summaries. Raw observations stay in the local report.
use super::*;
use sha2::{Digest, Sha256};

pub(super) const LIMIT: usize = 100;
const GROUP_MS: i64 = 600_000;

// Urgency and the basis for the observation are separate. Process timing
// alone cannot establish a successful write or transfer.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Risk {
    Health,
    Low,
    Medium,
    High,
}

impl Risk {
    fn label(self) -> &'static str {
        match self {
            Self::Health => "health",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Serialize)]
pub(super) struct Finding {
    id: u64,
    at: i64,
    last: i64,
    kind: &'static str,
    agent: usize,
    name: String,
    high: bool,
    risk: Risk,
    reason: &'static str,
    evidence: &'static str,
    #[serde(skip)]
    scope: (Option<i64>, Option<u64>),
    #[serde(skip_serializing_if = "Option::is_none")]
    tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<&'static str>,
    count: u64,
    // Applies only to the latest sample in a grouped discovery.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    baseline: bool,
    pub samples: Vec<String>,
    chain: activity::Lineage,
    value: Option<f64>,
    threshold: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    expected: bool,
    read: bool,
}

impl Finding {
    pub fn new(at: i64, kind: &'static str, agent: usize, name: &str) -> Self {
        let (risk, reason, evidence) = match kind {
            "cpu" | "memory" | "burst" => (Risk::Health, "runtime", "aggregate"),
            "outside" => (Risk::Low, "outside-workspace", "sample"),
            "repeat" => (Risk::Low, "repeat", "sample"),
            "sensitive" => (Risk::High, "sensitive", "sample"),
            "linked" => (Risk::High, "sensitive-peer", "sequence"),
            "edit" => (Risk::High, "read-only", "hook"),
            _ => (Risk::Medium, "new-peer", "sample"),
        };
        Self {
            id: 0,
            at,
            last: at,
            kind,
            agent,
            name: name.into(),
            high: risk == Risk::High,
            risk,
            reason,
            evidence,
            scope: (None, None),
            tool: None,
            outcome: None,
            count: 1,
            baseline: false,
            samples: vec![],
            chain: vec![],
            value: None,
            threshold: None,
            task: None,
            pattern: None,
            expected: false,
            read: false,
        }
    }

    fn assess(&mut self, risk: Risk, reason: &'static str) {
        self.risk = risk;
        self.high = risk == Risk::High;
        self.reason = reason;
    }

    pub fn file_context(
        mut self,
        task: Option<&scope::Task>,
        turn: Option<u64>,
        project_config: bool,
    ) -> Self {
        self.scope = (task.map(|t| t.started), turn);
        let boundary = task.map(|t| t.boundary(&self.samples[0]));
        if self.kind == "sensitive" && project_config && boundary.is_none_or(|b| b == "inside") {
            self.assess(Risk::Medium, "project-config");
        }
        if self.kind == "outside" && boundary == Some("outside") {
            self.assess(Risk::Medium, "outside-task");
        }
        self
    }

    pub fn restricted_network(mut self, turn: u64) -> Self {
        self.assess(Risk::High, "no-network");
        self.evidence = "process";
        self.scope.1 = Some(turn);
        self
    }

    pub fn sustained_launches(mut self) -> Self {
        self.assess(Risk::Medium, "launch-growth");
        self
    }

    pub fn evidence(mut self, sample: &str, chain: &activity::Lineage) -> Self {
        self.samples.push(sample.into());
        self.chain = chain.clone();
        self
    }

    pub fn measure(mut self, value: f64, threshold: f64) -> Self {
        self.value = Some(value);
        self.threshold = Some(threshold);
        self
    }
}

#[derive(Default, Serialize)]
pub(super) struct Center {
    pub feedback: feedback::Feedback,
    pub notifications: notify::Notifier,
    // Even an empty inbox identifies snapshots with persisted acknowledgements.
    pub inbox: Vec<inbox::Card>,
    pub archive_incomplete: bool,
    total: u64,
    #[serde(skip)]
    linked_through: u64,
    // New findings merged or evicted before this sample reaches link_prompts.
    #[serde(skip)]
    displaced: Option<VecDeque<Finding>>,
    items: VecDeque<Finding>,
    #[serde(skip)]
    seen: BTreeSet<[u8; 32]>,
    #[serde(skip)]
    changes: VecDeque<(i64, u64)>,
    #[serde(skip)]
    active: BTreeSet<(usize, &'static str)>,
}

pub fn external(peer: &str) -> bool {
    peer.parse::<std::net::SocketAddr>().is_ok_and(|addr| {
        let ip = addr.ip().to_canonical();
        !ip.is_loopback() && !ip.is_unspecified()
    })
}

pub fn unusual(kind: &str, resource: &str) -> bool {
    match kind {
        "peer" => external(resource),
        "outside" => {
            let path = resource
                .strip_prefix("/private/")
                .unwrap_or_else(|| resource.trim_start_matches('/'));
            !["tmp/", "var/tmp/", "var/folders/", "Library/Caches/"]
                .iter()
                .any(|prefix| path.starts_with(prefix))
                && !path
                    .strip_prefix("Users/")
                    .and_then(|tail| tail.split_once('/'))
                    .is_some_and(|(_, rest)| rest.starts_with("Library/Caches/"))
        }
        _ => false,
    }
}

impl Center {
    pub fn begin_prompt_sample(&mut self) {
        self.displaced = Some(VecDeque::new());
    }

    fn displace(&mut self, finding: Finding) {
        self.feedback.retire(finding.id);
        if finding.id <= self.linked_through || finding.samples.is_empty() {
            return;
        }
        if let Some(pending) = &mut self.displaced {
            if pending.len() == replay::LIMIT {
                pending.pop_front();
            }
            pending.push_back(finding);
        }
    }

    // Freeze links once, at detection. Never reassign an old finding after
    // new prompts arrive or a change of capture mode resets turn numbers.
    pub fn link_prompts(
        &mut self,
        replay: &replay::Log,
        prompts: &mut prompts::Timeline,
        baseline: Option<(&Snapshot, &BTreeSet<String>)>,
    ) {
        let mut displaced = self.displaced.take().unwrap_or_default();
        let previous = std::mem::replace(&mut self.linked_through, self.total);
        if previous == self.total {
            return;
        }
        let capture = prompts.mode != prompts::Mode::Off;
        if capture {
            prompts.retain_alerts(&self.items.iter().map(|f| f.id).collect());
        }
        let current = self.items.iter_mut().take_while(|f| f.id > previous);
        for (finding, visible) in current
            .map(|f| (f, true))
            .chain(displaced.iter_mut().map(|f| (f, false)))
        {
            finding.baseline =
                baseline.is_some() && matches!(finding.kind, "outside" | "peer" | "sensitive");
            if !capture {
                continue;
            }
            if let Some((snapshot, targets)) = baseline {
                // Replay deliberately omits ordinary files and peers on a
                // baseline. Only the latest discovery has a sampled owner.
                let Some((_, root)) = finding.chain.first().filter(|_| finding.baseline) else {
                    continue;
                };
                if let Some(owner) = snapshot
                    .current
                    .get(root)
                    .filter(|p| targets.contains(&p.executable))
                {
                    prompts.pin_baseline(finding.id, finding.last, *root, owner);
                }
                continue;
            }
            for (index, resource) in finding.samples.iter().enumerate() {
                let (kind, at) = match (finding.kind, index) {
                    ("linked", 0) => {
                        let Some(elapsed) = finding.value else {
                            continue;
                        };
                        (
                            "sensitive",
                            finding
                                .last
                                .saturating_sub((elapsed * 1000.).round() as i64),
                        )
                    }
                    ("linked", 1) => ("peer", finding.last),
                    (kind, 0) => (kind, finding.last),
                    // Grouped older paths have no observation timestamp.
                    _ => break,
                };
                if let Some(event) =
                    replay.alert_observation(at, &finding.chain, resource, kind, finding.task)
                {
                    if visible {
                        prompts.pin_alert(finding.id, index, event.id);
                    }
                    prompts.audit(finding.id, index, finding.kind, finding.risk.label(), event);
                }
            }
        }
    }

    // The dashboard presents repeated launches from one task as a single card.
    pub fn unread(&self) -> (usize, usize) {
        let mut tasks = BTreeSet::new();
        let mut total = 0;
        let mut high = 0;
        for item in self
            .items
            .iter()
            .filter(|i| i.risk >= Risk::Medium && !i.read && !i.expected)
        {
            if item.kind == "repeat" && item.task.is_some_and(|task| !tasks.insert(task)) {
                continue;
            }
            total += 1;
            high += usize::from(item.high);
        }
        for card in self.inbox.iter().filter(|c| !c.read) {
            total += 1;
            high += usize::from(card.high);
        }
        (total, high)
    }

    // A verdict acknowledges just this finding. Link reviews are independent:
    // an incorrect prompt association says nothing about the underlying risk.
    pub fn rate(&mut self, request: &str, prompts: &prompts::Timeline) -> bool {
        let mut parts = request.split(' ');
        let (Some(raw), Some(dimension), Some(value), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let Ok(id) = raw.parse::<u64>() else {
            return false;
        };
        let Some(item) = self.items.iter_mut().find(|item| item.id == id) else {
            return false;
        };
        if id.to_string() != raw || item.risk < Risk::Medium || item.expected {
            return false;
        }
        if dimension != "verdict" {
            let sample = match dimension {
                "0" => 0,
                "1" if item.kind == "linked" => 1,
                _ => return false,
            };
            if !prompts.can_rate_link(id, sample) {
                return false;
            }
        }
        if !self.feedback.apply(id, dimension, value) {
            return false;
        }
        if dimension == "verdict" && value != "clear" {
            item.read = true;
        }
        true
    }

    // A stale browser tab can only acknowledge IDs from its own snapshot.
    // A group that receives new evidence gets a new ID in add().
    pub fn mark_read(&mut self, ids: &str) -> bool {
        let mut selected = BTreeSet::new();
        let mut archived = BTreeSet::new();
        for (index, raw) in ids.split(',').enumerate() {
            if index >= LIMIT + inbox::LIMIT {
                return false;
            }
            if let Some(number) = raw.strip_prefix('a') {
                let Ok(id) = number.parse::<usize>() else {
                    return false;
                };
                if id == 0 || id > self.inbox.len() || self.inbox[id - 1].id != raw {
                    return false;
                }
                archived.insert(id - 1);
            } else {
                let Ok(id) = raw.parse::<u64>() else {
                    return false;
                };
                if id == 0 || id > self.total || id.to_string() != raw {
                    return false;
                }
                selected.insert(id);
            }
        }
        // Validate the complete batch before applying either set of marks.
        for index in archived {
            self.inbox[index].read = true;
        }
        for item in &mut self.items {
            if selected.contains(&item.id) {
                item.read = true;
            }
        }
        true
    }

    pub fn mark_all_read(&mut self) {
        for card in &mut self.inbox {
            card.read = true;
        }
        for item in &mut self.items {
            if !item.expected {
                item.read = true;
            }
        }
    }

    pub fn recent_high(&self, now: i64) -> usize {
        self.items
            .iter()
            .filter(|item| item.high && (0..GROUP_MS).contains(&now.saturating_sub(item.last)))
            .count()
    }

    pub fn match_rules(&mut self, rules: &BTreeMap<String, i64>) {
        for i in &mut self.items {
            i.expected = i.pattern.as_ref().is_some_and(|id| rules.contains_key(id));
        }
    }

    pub fn can_expect(&self, id: &str) -> bool {
        self.items
            .iter()
            .any(|i| i.kind == "repeat" && !i.high && i.pattern.as_deref() == Some(id))
    }

    pub fn protect(&mut self, tasks: &BTreeSet<u64>) {
        for item in &mut self.items {
            if item.task.is_some_and(|id| tasks.contains(&id)) {
                item.pattern = None;
            }
        }
    }

    pub fn discovery(
        &mut self,
        at: i64,
        agent: usize,
        name: &str,
        kind: &'static str,
        sample: &str,
        chain: &activity::Lineage,
    ) {
        self.add(Finding::new(at, kind, agent, name).evidence(sample, chain));
    }

    // A hook reports a request and possibly an outcome. Never copy its path
    // or prompt into the center, or claim the requested write took place.
    pub fn add_edit(&mut self, at: i64, agent: &str, tool: &str) -> u64 {
        let mut finding = Finding::new(at, "edit", 0, agent);
        finding.tool = Some(tool.to_owned());
        self.add(finding);
        self.total
    }

    pub fn edit_outcome(&mut self, id: u64, result: &'static str) {
        if let Some(item) = self
            .items
            .iter_mut()
            .find(|i| i.kind == "edit" && i.id == id)
        {
            item.outcome = Some(result);
        }
    }

    pub fn add(&mut self, mut event: Finding) {
        if let Some(sample) = event.samples.first().filter(|_| event.kind == "sensitive") {
            let key = Sha256::new()
                .chain_update(event.agent.to_le_bytes())
                .chain_update(event.scope.0.unwrap_or_default().to_le_bytes())
                .chain_update(event.scope.1.unwrap_or_default().to_le_bytes())
                .chain_update(sample)
                .finalize()
                .into();
            if self.seen.contains(&key) {
                return;
            }
            if self.seen.len() < 4096 {
                self.seen.insert(key);
            }
        }
        // Only combine like evidence from one application. Keep the most recent
        // chain with its own observation. New evidence reopens a reviewed group.
        let prior = self.items.iter().position(|i| {
            i.kind == event.kind
                && i.agent == event.agent
                && (0..GROUP_MS).contains(&event.at.saturating_sub(i.at))
                && !matches!(event.kind, "repeat" | "edit")
                && event.scope == i.scope
                && event.reason == i.reason
        });
        if let Some(old) = prior.and_then(|index| self.items.remove(index)) {
            event.at = old.at;
            event.count += old.count;
            if old.chain == event.chain && matches!(event.kind, "sensitive" | "outside" | "peer") {
                for s in &old.samples {
                    if event.samples.len() == 3 {
                        break;
                    }
                    if !event.samples.contains(s) {
                        event.samples.push(s.clone());
                    }
                }
            }
            self.displace(old);
        } else if event.high {
            self.notifications.request();
        }
        self.total += 1;
        event.id = self.total;
        self.items.push_front(event);
        if self.items.len() > LIMIT {
            // Prefer the oldest quiet observation over actionable evidence.
            let index = self
                .items
                .iter()
                .rposition(|i| i.risk < Risk::Medium || i.expected || i.read)
                .or_else(|| self.items.iter().rposition(|i| !i.high))
                .unwrap_or(LIMIT);
            if let Some(old) = self.items.remove(index) {
                self.displace(old);
            }
        }
    }

    pub fn workspace(&mut self, at: i64, delta: Option<u64>) {
        let Some(n) = delta else {
            self.changes.clear();
            self.active.remove(&(0, "burst"));
            return;
        };
        self.changes
            .retain(|(then, _)| (0..30_000).contains(&at.saturating_sub(*then)));
        self.changes.push_back((at, n));
        let count: u64 = self.changes.iter().map(|(_, n)| n).sum();
        self.level(at, 0, "", "burst", count as f64, 20.);
    }

    pub fn level(
        &mut self,
        at: i64,
        agent: usize,
        name: &str,
        kind: &'static str,
        value: f64,
        threshold: f64,
    ) {
        if value < threshold {
            self.active.remove(&(agent, kind));
        } else if self.active.insert((agent, kind)) {
            self.add(Finding::new(at, kind, agent, name).measure(value, threshold));
        }
    }

    pub fn retain_agents(&mut self, current: impl Fn(usize) -> bool) {
        self.active.retain(|(id, _)| *id == 0 || current(*id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn agent(path: &str, parent: u32) -> Process {
        Process {
            parent,
            started: "start".into(),
            executable: path.into(),
        }
    }
    #[test]
    fn risk_quiet_activity_and_health_leave_unread_and_recent_high_clear() {
        let mut c = Center::default();
        c.discovery(10, 1, "agent", "outside", "/project-other/x", &vec![]);
        c.add(Finding::new(20, "repeat", 1, "agent").measure(6., 6.));
        c.level(30, 1, "agent", "cpu", 205., 200.);
        c.level(40, 1, "agent", "memory", 4100., 4096.);
        c.workspace(50, Some(25));
        assert_eq!(c.unread(), (0, 0));
        assert_eq!(c.recent_high(50), 0);
        let data = serde_json::to_value(&c).unwrap();
        assert_eq!(data["items"][0]["risk"], "health");
        assert_eq!(data["items"][0]["evidence"], "aggregate");
        assert_eq!(data["items"][4]["risk"], "low");
        c.discovery(60, 1, "agent", "peer", "192.0.2.1:443", &vec![]);
        assert_eq!(c.unread(), (1, 0));
    }

    #[test]
    fn risk_health_and_activity_churn_do_not_displace_high_findings() {
        let mut c = Center::default();
        c.add(Finding::new(1, "sensitive", 1, "agent"));
        for n in 0..120 {
            c.add(Finding::new(2, "repeat", n, "agent"));
        }
        assert_eq!(c.items.len(), LIMIT);
        assert_eq!(c.unread(), (1, 1));
    }

    #[test]
    fn risk_distinguishes_project_config_from_credentials_and_explicit_rules() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().canonicalize().unwrap();
        let mut tracker =
            review::Tracker::new(vec![work.clone()], None, vec![work.join("secure")]).unwrap();
        let targets = BTreeSet::from(["/agent".into()]);
        let mut snapshot = Snapshot::default();
        snapshot.current.insert(1, agent("/agent", 0));
        snapshot
            .files
            .insert((1, work.join(".env").to_string_lossy().into_owned()));
        tracker.observe(&snapshot, &targets, 1, None);
        assert_eq!(tracker.view.alerts.unread(), (1, 0));
        let prior = snapshot;
        let mut snapshot = Snapshot {
            current: prior.current.clone(),
            ..Default::default()
        };
        snapshot
            .files
            .insert((1, work.join("secure/.env").to_string_lossy().into_owned()));
        snapshot
            .files
            .insert((1, "/Users/example/.ssh/id_ed25519".into()));
        tracker.observe(&snapshot, &targets, 2, Some(&prior));
        assert_eq!(tracker.view.alerts.unread(), (2, 1));
        let prior = snapshot;
        let mut next = Snapshot {
            current: prior.current.clone(),
            ..Default::default()
        };
        next.files.insert((
            1,
            work.join(".env.production").to_string_lossy().into_owned(),
        ));
        tracker.observe(&next, &targets, 3, Some(&prior));
        assert!(
            tracker.view.alerts.items[0].high,
            "production configuration must stay high"
        );
    }

    #[test]
    fn risk_repeated_launch_growth_requires_more_samples_before_review() {
        let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
        let targets = BTreeSet::from(["/agent".into()]);
        let mut prior = Snapshot::default();
        prior.current.insert(1, agent("/agent", 0));
        tracker.observe(&prior, &targets, 0, None);
        for tick in 1..=7 {
            let mut next = Snapshot::default();
            next.current.insert(1, agent("/agent", 0));
            for n in 0..4 {
                next.current.insert(10 * tick + n, agent("/bin/tool", 1));
            }
            tracker.observe(&next, &targets, i64::from(tick) * 2000, Some(&prior));
            prior = next;
            assert_eq!(tracker.view.alerts.unread(), (usize::from(tick >= 6), 0));
        }
        assert_eq!(tracker.view.alerts.total, 2);
    }

    #[test]
    fn feedback_rates_only_live_alerts_without_trusting_future_evidence() {
        let mut c = Center::default();
        let prompts = prompts::Timeline::default();
        c.add(Finding::new(1, "sensitive", 1, "app"));
        c.add(Finding::new(2, "outside", 1, "app"));
        for bad in [
            "1",
            "1 verdict",
            "1 verdict abnormal extra",
            "1  verdict expected",
            "01 verdict expected",
            "+1 verdict expected",
            "a1 verdict expected",
            "1 verdict correct",
            "2 verdict expected",
            "3 verdict abnormal",
            "1 0 wrong",
            "1 1 correct",
        ] {
            assert!(!c.rate(bad, &prompts), "{bad}");
        }
        assert_eq!(c.unread().0, 1);
        assert!(c.rate("1 verdict abnormal", &prompts));
        assert!(c.rate("1 verdict clear", &prompts));
        assert_eq!(c.unread().0, 0);
        assert!(c.rate("1 verdict expected", &prompts));
        assert!(!c.items[1].expected);
        c.add(Finding::new(3, "sensitive", 1, "app"));
        assert_eq!(c.unread().0, 1);
        assert!(!c.rate("1 verdict clear", &prompts));
        let f = serde_json::json!(c.feedback);
        assert_eq!(f["entries"], serde_json::json!({}));
        assert_eq!(f["totals"]["expected"], 1);
    }

    #[test]
    fn archive_marks_are_atomic_and_distinct_from_reused_live_ids() {
        let mut c = Center::default();
        c.add(Finding::new(10, "sensitive", 1, "test"));
        // An archive ID is never interpreted as a numeric ID.
        assert!(!c.mark_read("1,a1"));
        assert_eq!(c.unread(), (1, 1));
        c.inbox = serde_json::from_value(serde_json::json!([
            {"id":"a1","archive":"live-20261218-100000-123456789","finding":1,"kind":"outside","name":"test","last":1,"high":false,"read":false},
            {"id":"a2","archive":"live-20261219-100000-123456789","finding":1,"kind":"sensitive","name":"test","last":2,"high":true,"read":false}
        ])).unwrap();
        for invalid in [
            "1,a3", "a0", "a01", "a2,1,", "a2,-1", "a2,0", "a1,a", "a1,2",
        ] {
            assert!(!c.mark_read(invalid));
            assert_eq!(c.unread(), (3, 2));
        }
        assert!(c.mark_read("a1"));
        assert!(c.mark_read("a1"));
        assert_eq!(c.unread(), (2, 2));
        assert!(!c.items[0].read);
        assert!(c.mark_read("1,a2"));
        assert_eq!(c.unread(), (0, 0));
    }

    #[test]
    fn reading_an_alert_preserves_evidence_and_never_clears_newer_events() {
        let mut c = Center::default();
        c.discovery(1, 1, "app", "sensitive", "/a", &vec![]);
        c.discovery(2, 1, "app", "peer", "example", &vec![]);
        assert_eq!(c.unread(), (2, 1));
        for invalid in ["", "0", "1,3", "1,", "1,-2", "1,abc"] {
            assert!(!c.mark_read(invalid));
        }
        assert_eq!(c.unread(), (2, 1));
        assert!(c.mark_read("1,2"));
        assert_eq!(c.unread(), (0, 0));
        assert_eq!(c.recent_high(3), 1);
        c.discovery(3, 1, "app", "sensitive", "/b", &vec![]);
        assert_eq!(c.items[0].samples, ["/b", "/a"]);
        assert!(c.mark_read("1,2"));
        assert_eq!(c.unread(), (1, 1));
        for _ in 0..2 {
            let mut repeat = Finding::new(4, "repeat", 1, "app").sustained_launches();
            repeat.task = Some(10);
            c.add(repeat);
        }
        assert_eq!(c.unread(), (2, 1));
        c.mark_all_read();
        assert_eq!(c.unread(), (0, 0));
        let mut expected = Finding::new(5, "repeat", 1, "app");
        expected.expected = true;
        c.add(expected);
        assert_eq!(c.unread(), (0, 0));
    }

    #[test]
    fn discoveries_use_the_right_baseline_and_exclude_routine_events() {
        let root = tempfile::tempdir().unwrap();
        let mut tracker = review::Tracker::new(vec![root.path().into()], None, vec![]).unwrap();
        let targets = BTreeSet::from(["/a/agent".into(), "/b/agent".into()]);
        let mut s = Snapshot::default();
        s.current.insert(1, agent("/a/agent", 0));
        s.current.insert(2, agent("/b/agent", 1));
        s.current.insert(3, agent("/bin/tool", 2));
        s.peers.insert((1, "192.0.2.1:443".into()));
        s.files.insert((1, "/workspace/test".into()));
        tracker.observe(&s, &targets, 0, None);
        assert!(tracker.view.alerts.items.is_empty());
        for p in [
            "127.0.0.1:7890",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "192.0.2.1:443",
        ] {
            s.peers.insert((3, p.into()));
        }
        for p in [
            "/tmp/a",
            "/private/var/folders/x",
            "/Users/me/Library/Caches/y",
            "/workspace/test",
        ] {
            s.files.insert((3, p.into()));
        }
        s.partial = true;
        tracker.observe(&s, &targets, 2000, None);
        assert!(tracker.view.alerts.items.is_empty());
        s.partial = false;
        tracker.observe(&s, &targets, 4000, None);
        tracker.observe(&s, &targets, 6000, Some(&s));
        let c = &tracker.view.alerts;
        assert_eq!(c.total, 2);
        assert_eq!(c.items[0].kind, "peer");
        assert_eq!(c.items[1].kind, "outside");
        assert!(c
            .items
            .iter()
            .all(|i| i.agent == 2 && !i.high && i.chain.len() == 2));
    }

    #[test]
    fn sensitive_paths_are_immediate_and_link_only_contiguous_same_process_peers() {
        for continuous in [true, false] {
            let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
            let targets = BTreeSet::from(["/agent".into()]);
            let mut s = Snapshot::default();
            s.current.insert(1, agent("/agent", 0));
            s.files.insert((1, "/tmp/.env".into()));
            tracker.observe(&s, &targets, 10, None);
            assert_eq!(tracker.view.alerts.items[0].kind, "sensitive");
            let mut t = Snapshot {
                current: s.current.clone(),
                files: s.files.clone(),
                ..Default::default()
            };
            t.peers.insert((1, "192.0.2.1:443".into()));
            tracker.observe(&t, &targets, 2010, continuous.then_some(&s));
            tracker.observe(&t, &targets, 4010, Some(&t));
            let c = &tracker.view.alerts;
            assert_eq!(c.total, if continuous { 3 } else { 2 });
            let link = c.items.iter().find(|i| i.kind == "linked");
            assert_eq!(link.is_some(), continuous);
            if let Some(i) = link {
                assert!(i.high);
                assert_eq!(i.value, Some(2.));
                assert_eq!(i.samples, ["/tmp/.env", "192.0.2.1:443"]);
            }
        }
    }

    #[test]
    fn repeats_require_distinct_samples_in_the_same_generation() {
        for gap in [true, false] {
            let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
            let targets = BTreeSet::from(["/agent".into()]);
            let mut last = Snapshot::default();
            last.current.insert(1, agent("/agent", 0));
            tracker.observe(&last, &targets, 0, None);
            for tick in 1..=4 {
                let mut next = Snapshot::default();
                next.current.insert(1, agent("/agent", 0));
                for n in 0..4 {
                    next.current.insert(10 * tick + n, agent("/bin/tool", 1));
                }
                tracker.observe(
                    &next,
                    &targets,
                    i64::from(tick) * 2000,
                    (!(gap && tick == 2)).then_some(&last),
                );
                last = next;
                assert_eq!(tracker.view.alerts.total, u64::from(!gap && tick >= 3));
            }
        }
    }

    #[test]
    fn sensitive_detection_is_independent_of_the_trace_window() {
        let mut tracker = review::Tracker::new(vec![], None, vec!["/protected".into()]).unwrap();
        let targets = BTreeSet::from(["/agent".into()]);
        let mut s = Snapshot::default();
        s.current.insert(1, agent("/agent", 0));
        for i in 0..80 {
            s.files.insert((1, format!("/protected/test-{i}")));
        }
        tracker.observe(&s, &targets, 10, None);
        tracker.observe(&s, &targets, 2010, Some(&s));
        assert_eq!(tracker.view.alerts.total, 80);
        assert_eq!(tracker.view.alerts.items.len(), 1);
        assert_eq!(tracker.view.alerts.items[0].count, 80);
    }

    #[test]
    fn workspace_burst_ignores_gaps_and_does_not_repeat_while_active() {
        let mut center = Center::default();
        for (i, n) in [Some(19), None, Some(5), Some(15), Some(7)]
            .into_iter()
            .enumerate()
        {
            center.workspace(i as i64 * 2000, n);
        }
        assert_eq!(center.total, 1);
        assert_eq!(center.items[0].value, Some(20.));
        assert_eq!(center.items[0].last, 6000);
        center.workspace(40_000, Some(2));
        assert_eq!(center.total, 1);
        center.workspace(42_000, Some(20));
        assert_eq!(center.total, 2);
        assert_eq!(center.items.len(), 1);
        assert_eq!(center.items[0].count, 2);
        assert_eq!(center.items[0].id, 2);
        assert_eq!(center.items[0].value, Some(22.));
    }

    #[test]
    fn sensitive_evidence_revokes_eligibility_for_the_matching_session_only() {
        let mut c = Center::default();
        for (id, key) in [(1, "first"), (2, "second")] {
            let mut f = Finding::new(0, "repeat", 1, "agent");
            f.task = Some(id);
            f.pattern = Some(key.into());
            c.add(f);
        }
        assert!(c.can_expect("first"));
        c.protect(&BTreeSet::from([1]));
        assert!(!c.can_expect("first"));
        assert!(c.can_expect("second"));
        assert_eq!(c.items.len(), 2);
    }

    #[test]
    fn summary_is_bounded_and_new_evidence_renews_the_id() {
        let mut c = Center::default();
        for i in 0..120 {
            c.add(Finding::new(0, "peer", i, "agent"));
        }
        assert_eq!(c.items.len(), LIMIT);
        for i in 1..10 {
            c.discovery(
                i,
                119,
                "agent",
                "peer",
                &format!("192.0.2.{i}:443"),
                &vec![],
            );
        }
        assert_eq!(c.items[0].count, 10);
        assert_eq!(c.items[0].samples.len(), 3);
        assert_eq!(c.items[0].id, 129);
        c.add(Finding::new(GROUP_MS, "peer", 119, "agent"));
        assert_eq!(c.items[0].count, 1);
    }
}
