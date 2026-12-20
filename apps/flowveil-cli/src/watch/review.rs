// Licensed under the Apache License, Version 2.0.

use super::*;
use flowveil_storage::baseline::{Average, BaselineStore, Observation};
use sha2::{Digest, Sha256};
use std::path::Path;

const MAX_REVIEWS: usize = 100;
#[derive(Serialize)]
pub(super) struct Review {
    pub prompts: prompts::Timeline,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<scope::Task>,
    pub alerts: alerts::Center,
    activity: activity::Activity,
    replay: replay::Log,
    usage: resources::Usage,
    pub listeners: network::Listeners,
    started: i64,
    workspaces: Vec<PathBuf>,
    persistent: bool,
    outside: Vec<usize>,
    candidates: BTreeMap<usize, String>,
    items: VecDeque<Item>,
    total: u64,
    profiles: Vec<Profile>,
    applications: BTreeMap<String, &'static str>,
    unavailable: bool,
    incomplete: bool,
}

#[derive(Serialize)]
struct Item {
    id: u64,
    at: i64,
    kind: &'static str,
    agent: String,
    pid: u32,
    program: String,
    resource: String,
    rule: Option<String>,
    hint: Option<&'static str>,
    chain: activity::Lineage,
    #[serde(skip_serializing_if = "Option::is_none")]
    family: Option<String>,
}

#[derive(Serialize)]
struct Profile {
    agent: String,
    roots: Vec<u32>,
    counts: [usize; 3],
    week: Window,
    month: Window,
}

#[derive(Serialize)]
struct Window {
    days: usize,
    samples: usize,
    mean: [f64; 3],
}
impl From<Average> for Window {
    fn from(value: Average) -> Self {
        Self {
            days: value.days,
            samples: value.samples,
            mean: value.mean,
        }
    }
}

pub(super) struct Tracker {
    store: BaselineStore,
    ordinals: BTreeMap<String, usize>,
    next_ordinal: usize,
    pub(super) sensitive: Vec<PathBuf>,
    pub view: Review,
    pub journal: daily::Journal,
}

struct Group<'a> {
    roots: Vec<u32>,
    input: Observation,
    resources: Vec<(&'static str, u32, &'a str)>,
}

impl<'a> Group<'a> {
    fn add(&mut self, kind: &'static str, pid: u32, resource: &'a str) {
        let token = Sha256::new()
            .chain_update(kind)
            .chain_update([0])
            .chain_update(resource)
            .finalize()
            .into();
        self.input.keys.push(token);
        self.resources.push((kind, pid, resource));
    }
}

impl Tracker {
    pub fn new(
        workspaces: Vec<PathBuf>,
        file: Option<&Path>,
        sensitive: Vec<PathBuf>,
    ) -> Result<Self> {
        let mut roots = BTreeSet::new();
        for root in workspaces {
            let dir = root.canonicalize()?;
            if dir.to_str().is_none() {
                return Err("workspace path must be UTF-8".into());
            }
            roots.insert(dir);
        }
        Ok(Self {
            sensitive,
            store: BaselineStore::open(file)?,
            ordinals: BTreeMap::new(),
            next_ordinal: 1,
            journal: daily::Journal::default(),
            view: Review {
                prompts: prompts::Timeline::default(),
                task: None,
                alerts: alerts::Center::default(),
                activity: activity::Activity::default(),
                replay: replay::Log::default(),
                usage: resources::Usage::default(),
                listeners: network::Listeners::default(),
                started: chrono::Utc::now().timestamp_millis(),
                workspaces: roots.into_iter().collect(),
                persistent: file.is_some(),
                outside: vec![],
                candidates: BTreeMap::new(),
                items: VecDeque::new(),
                profiles: vec![],
                applications: BTreeMap::new(),
                total: 0,
                unavailable: false,
                incomplete: false,
            },
        })
    }

    pub fn protected(&self, path: &str) -> bool {
        flowveil_detection::assets::asset_hint(Path::new(path), &self.sensitive).is_some()
    }

    pub fn eligible(&self, id: &str) -> bool {
        self.view.candidates.values().any(|v| v == id)
            || self
                .view
                .items
                .iter()
                .any(|i| i.rule.as_deref() == Some(id))
    }

    pub fn observe(
        &mut self,
        snapshot: &Snapshot,
        targets: &BTreeSet<String>,
        at: i64,
        previous: Option<&Snapshot>,
    ) {
        self.collect(snapshot, targets, at, previous);
        let view = &mut self.view;
        let baseline = previous.filter(|s| !s.partial).is_none();
        view.alerts.link_prompts(
            &view.replay,
            &mut view.prompts,
            baseline.then_some((snapshot, targets)),
        );
    }

    fn collect(
        &mut self,
        snapshot: &Snapshot,
        targets: &BTreeSet<String>,
        at: i64,
        previous: Option<&Snapshot>,
    ) {
        // Release changes must not renumber other agents or reuse historical IDs.
        self.ordinals.retain(|k, _| targets.contains(k));
        for target in targets {
            if !self.ordinals.contains_key(target) {
                self.ordinals.insert(target.clone(), self.next_ordinal);
                self.next_ordinal += 1;
            }
        }
        let (day, hour) = self
            .journal
            .sample(at, snapshot.partial, previous.is_some());
        let view = &mut self.view;
        let before = view.activity.signals(at);
        view.activity
            .observe(snapshot, previous, targets, &self.sensitive, at);
        day.signal(before, view.activity.signals(at));
        view.profiles.clear();
        view.outside.clear();
        view.candidates.clear();
        view.incomplete = snapshot.partial;
        if !view.workspaces.is_empty() {
            for (i, (pid, file)) in snapshot.files.iter().enumerate() {
                if !view
                    .workspaces
                    .iter()
                    .any(|root| Path::new(file).starts_with(root))
                {
                    view.outside.push(i);
                    if !snapshot.partial
                        && flowveil_detection::assets::asset_hint(Path::new(file), &self.sensitive)
                            .is_none()
                    {
                        if let Some(id) = trust::exact(&snapshot.current[pid].executable, file) {
                            view.candidates.insert(i, id);
                        }
                    }
                }
            }
        }
        if snapshot.partial {
            view.prompts.interrupt();
            view.replay.interrupt();
            return;
        }
        // Attribute a helper to its nearest selected ancestor, never to a
        // different agent just because the processes share a display name.
        let mut owners = BTreeMap::new();
        let mut groups = BTreeMap::new();
        for (&pid, process) in &snapshot.current {
            let mut id = pid;
            let mut chain = Vec::new();
            let root = loop {
                if let Some(&owner) = owners.get(&id) {
                    break Some(owner);
                }
                let Some(p) = snapshot.current.get(&id) else {
                    break None;
                };
                if targets.contains(&p.executable) {
                    break Some(id);
                }
                if chain.len() >= snapshot.current.len() {
                    break None;
                }
                chain.push(id);
                id = p.parent;
            };
            let Some(root) = root else {
                view.prompts.interrupt();
                if let Some(task) = &mut view.task {
                    task.interrupt();
                }
                day.gaps = true;
                view.activity.gaps = true;
                view.replay.interrupt();
                view.incomplete = true;
                return;
            };
            owners.insert(pid, root);
            for child in chain {
                owners.insert(child, root);
            }
            let target = snapshot.current[&root].executable.as_str();
            let entry = groups.entry(target).or_insert_with(|| Group {
                roots: Vec::new(),
                input: Observation {
                    agent: Sha256::digest(target.as_bytes()).into(),
                    counts: [0; 3],
                    keys: vec![],
                },
                resources: vec![],
            });
            entry.input.counts[0] += 1;
            if pid == root {
                entry.roots.push(root);
            } else {
                entry.add("program", pid, &process.executable);
            }
        }
        view.usage
            .observe(at, previous.is_some(), snapshot, &owners, &self.ordinals);
        if let Some(task) = &mut view.task {
            task.observe(snapshot, previous, at, &owners, &self.sensitive);
        }
        let before_replay = view.replay.cursor();
        view.replay.observe(
            at,
            snapshot,
            previous,
            replay::Context {
                task: view.task.as_ref().filter(|task| task.ended.is_none()),
                activity: &view.activity,
                targets,
                owners: &owners,
                listeners: &view.listeners,
                sensitive: &self.sensitive,
                workspaces: &view.workspaces,
            },
        );
        if previous.is_none() {
            view.prompts.interrupt();
        }
        if view.prompts.mode != prompts::Mode::Off {
            view.replay
                .link_prompts(before_replay, snapshot, targets, &mut view.prompts);
            if previous.is_some_and(|s| !s.partial) {
                view.alerts.begin_prompt_sample();
            }
        }
        view.activity
            .linked_alerts(at, &owners, snapshot, &self.ordinals, &mut view.alerts);
        view.replay
            .alerts(at, &owners, snapshot, &self.ordinals, &mut view.alerts);
        view.usage.alerts(&mut view.alerts);
        let agent = |id: &u32| snapshot.current[&owners[id]].executable.as_str();
        // An explicit restriction applies to familiar destinations too.
        // Only a unique process match can elevate a peer, never timing alone.
        let mut restricted = BTreeSet::new();
        for event in view.replay.new_peers(before_replay) {
            let Some((turn, true)) = view.prompts.risk_context(event.id) else {
                continue;
            };
            let Some((_, pid)) = event.chain.last() else {
                continue;
            };
            let target = agent(pid);
            let name =
                application::label(target).unwrap_or_else(|| snapshot.current[&owners[pid]].name());
            view.alerts.add(
                alerts::Finding::new(at, "peer", self.ordinals[target], name)
                    .evidence(&event.resource, &event.chain)
                    .restricted_network(turn),
            );
            restricted.insert((*pid, event.resource.as_str()));
        }
        let task = view.task.as_ref().filter(|t| t.ended.is_none());
        for (i, entry @ (pid, file)) in snapshot.files.iter().enumerate() {
            // Check all matching paths, even if the 64-trace correlation
            // window filled up in this one sample.
            if view.activity.sensitive(i)
                && !previous.is_some_and(|old| {
                    old.current.get(pid) == snapshot.current.get(pid) && old.files.contains(entry)
                })
            {
                let target = agent(pid);
                let name = application::label(target)
                    .unwrap_or_else(|| snapshot.current[&owners[pid]].name());
                let chain = activity::lineage(&snapshot.current, targets, *pid);
                let turn = if view.prompts.mode == prompts::Mode::Off {
                    None
                } else {
                    view.replay
                        .alert_observation(at, &chain, file, "sensitive", None)
                        .and_then(|e| view.prompts.risk_context(e.id))
                        .map(|(number, _)| number)
                };
                // An in-project .env is still reviewable. Explicit sensitive
                // rules and credential/key matches retain their high priority.
                let project_config = !view.workspaces.is_empty()
                    && view.outside.binary_search(&i).is_err()
                    && matches!(
                        Path::new(file).file_name().and_then(|n| n.to_str()),
                        Some(".env" | ".env.local" | ".env.development" | ".env.test")
                    )
                    && flowveil_detection::assets::asset_hint(Path::new(file), &self.sensitive)
                        == Some("Environment file");
                view.alerts.add(
                    alerts::Finding::new(at, "sensitive", self.ordinals[target], name)
                        .evidence(file, &chain)
                        .file_context(task, turn, project_config),
                );
            }
            let group = groups.get_mut(agent(pid)).unwrap();
            group.input.counts[1] += 1;
            if view.outside.binary_search(&i).is_ok() {
                group.add("outside", *pid, file);
            }
        }
        for (pid, peer) in &snapshot.peers {
            let group = groups.get_mut(agent(pid)).unwrap();
            group.input.counts[2] += 1;
            group.add("peer", *pid, peer);
        }
        let inputs: Vec<_> = groups
            .values_mut()
            .map(|g| std::mem::take(&mut g.input))
            .collect();
        let Ok(results) = self.store.observe(at.div_euclid(60000), &inputs) else {
            day.gaps = true;
            view.activity.gaps = true;
            view.unavailable = true;
            return;
        };
        view.unavailable = false;
        for (((target, group), input), comparison) in groups.into_iter().zip(inputs).zip(results) {
            let agent = snapshot.current[&group.roots[0]].name();
            let app = day.app(application::label(target).unwrap_or(agent));
            let ordinal = self.ordinals[target];
            let label = format!("{agent} #{ordinal}");
            if let Some(app) = application::label(target) {
                view.applications.insert(label.clone(), app);
            }
            view.profiles.push(Profile {
                agent: label.clone(),
                roots: group.roots,
                counts: input.counts,
                week: comparison.week.into(),
                month: comparison.month.into(),
            });
            for i in comparison.new {
                let (kind, pid, resource) = group.resources[i];
                day.discovery(hour, &app, kind, resource);
                view.activity.discovery(kind);
                view.total += 1;
                let hint = if kind == "outside" {
                    flowveil_detection::assets::asset_hint(Path::new(resource), &self.sensitive)
                } else {
                    None
                };
                let chain = activity::lineage(&snapshot.current, targets, pid);
                if hint.is_none() && alerts::unusual(kind, resource) {
                    let name = application::label(target).unwrap_or(agent);
                    if kind == "outside" {
                        view.alerts.add(
                            alerts::Finding::new(at, kind, ordinal, name)
                                .evidence(resource, &chain)
                                .file_context(task, None, false),
                        );
                    } else if !restricted.contains(&(pid, resource)) {
                        view.alerts
                            .discovery(at, ordinal, name, kind, resource, &chain);
                    }
                }
                let family = if kind == "outside" && hint.is_none() {
                    view.replay.family(snapshot, &chain)
                } else {
                    None
                };
                view.items.push_front(Item {
                    hint,
                    rule: if kind == "outside" && hint.is_none() {
                        trust::exact(&snapshot.current[&pid].executable, resource)
                    } else {
                        None
                    },
                    id: view.total,
                    at,
                    kind,
                    agent: label.clone(),
                    pid,
                    program: snapshot.current[&pid].name().into(),
                    resource: resource.into(),
                    chain,
                    family,
                });
                view.items.truncate(MAX_REVIEWS);
            }
        }
        // A long-lived release follower can see many versions. Keep labels
        // only for current profiles and discoveries still available to review.
        view.applications.retain(|agent, _| {
            view.profiles.iter().any(|p| p.agent == *agent)
                || view.items.iter().any(|i| i.agent == *agent)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn process(parent: u32, path: &str) -> Process {
        Process {
            parent,
            executable: path.into(),
            started: "now".into(),
        }
    }
    #[test]
    fn trust_candidates_exclude_sensitive_and_in_workspace_paths() {
        let root = tempfile::tempdir().unwrap();
        let mut tracker =
            Tracker::new(vec![root.path().into()], None, vec!["/custom".into()]).unwrap();
        let mut snap = Snapshot::default();
        snap.current.insert(1, process(0, "/agent"));
        let targets = BTreeSet::from(["/agent".into()]);
        tracker.observe(&snap, &targets, 1, None);
        for path in ["/work/.env", "/custom/file", "/work/normal"] {
            snap.files.insert((1, path.into()));
        }
        snap.files.insert((
            1,
            root.path()
                .canonicalize()
                .unwrap()
                .join("file")
                .display()
                .to_string(),
        ));
        tracker.observe(&snap, &targets, 2001, None);
        assert_eq!(tracker.view.candidates.len(), 1);
        assert!(tracker.eligible(&trust::exact("/agent", "/work/normal").unwrap()));
        assert!(!tracker.eligible(&trust::exact("/agent", "/custom/file").unwrap()));
        assert!(!tracker.eligible(&trust::exact("/agent", "/work/.env").unwrap()));
    }
    #[test]
    fn suppresses_initial_resources_and_groups_per_agent() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut tracker = Tracker::new(vec![root.clone()], None, vec![]).unwrap();
        let targets = BTreeSet::from(["/a/agent".into(), "/b/agent".into()]);
        let mut snapshot = Snapshot::default();
        snapshot.current.insert(1, process(0, "/a/agent"));
        snapshot.current.insert(2, process(1, "/b/agent"));
        snapshot.files.insert((1, "/already/open".into()));
        snapshot.peers.insert((1, "192.0.2.10:443".into()));
        tracker.observe(&snapshot, &targets, 0, None);
        assert_eq!(tracker.view.outside.len(), 1);
        assert_eq!(tracker.view.total, 0);
        snapshot.current.insert(3, process(2, "/bin/helper"));
        snapshot.current.insert(4, process(2, "/bin/helper"));
        snapshot
            .files
            .insert((3, root.join("inside").display().to_string()));
        snapshot
            .files
            .insert((3, format!("{}-sibling/private", root.display())));
        snapshot.peers.insert((3, "192.0.2.10:443".into()));
        snapshot.partial = true;
        tracker.observe(&snapshot, &targets, 2000, None);
        assert_eq!(tracker.view.total, 0);
        snapshot.partial = false;
        tracker.observe(&snapshot, &targets, 4000, None);
        tracker.observe(&snapshot, &targets, 6000, None);
        assert_eq!(tracker.view.outside.len(), 2);
        assert_eq!(tracker.view.total, 3);
        assert!(tracker
            .view
            .items
            .iter()
            .all(|i| i.agent == "agent #2" && i.pid == 3));
        assert_eq!(tracker.view.profiles[1].counts, [3, 2, 1]);
    }
}
