// Licensed under the Apache License, Version 2.0.

//! Carry unread group headers and feedback totals across managed restarts.
//! Restored cards never enter the live detector, notifier, replay or prompt timeline.
use super::*;
use serde::Deserialize;
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub(super) const LIMIT: usize = 256;

#[derive(Serialize, Deserialize)]
pub(super) struct Card {
    // Stable for the lifetime of the current control nonce, including after reads.
    pub id: String,
    archive: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    legacy: bool,
    finding: u64,
    last: i64,
    name: String,
    kind: String,
    pub high: bool,
    pub read: bool,
}

// Decode only these fields. Paths, prompt previews and control data stay in
// their original snapshot, even when the new run has preview capture enabled.
#[derive(Deserialize)]
struct Snapshot {
    review: Review,
}
#[derive(Deserialize)]
struct Review {
    alerts: Prior,
}
#[derive(Deserialize)]
struct Prior {
    items: Vec<Summary>,
    inbox: Option<Vec<Card>>,
    #[serde(default)]
    feedback: HistoricalFeedback,
}
#[derive(Default, Deserialize)]
struct HistoricalFeedback {
    totals: feedback::Totals,
}
#[derive(Deserialize)]
struct Summary {
    id: u64,
    last: i64,
    name: String,
    kind: String,
    high: bool,
    read: bool,
    expected: bool,
    task: Option<u64>,
    risk: Option<String>,
}

fn valid_archive(base: &str, name: &str) -> bool {
    let Some(suffix) = name.strip_prefix(base) else {
        return false;
    };
    suffix.len() == 26
        && suffix.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 0 | 9 | 16) {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
}

fn report(dir: &Path) -> Option<File> {
    use rustix::fs::{open, openat, Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let folder = File::from(open(dir, flags | OFlags::DIRECTORY, Mode::empty()).ok()?);
    let private = |m: &std::fs::Metadata| {
        m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o077 == 0
    };
    if !private(&folder.metadata().ok()?) {
        return None;
    }
    let file = |name| {
        let f = File::from(openat(&folder, name, flags, Mode::empty()).ok()?);
        let m = f.metadata().ok()?;
        (m.is_file() && private(&m) && m.nlink() == 1).then_some(f)
    };
    file(monitor::LEASE)?;
    file("index.html")
}

fn load(dir: &Path) -> Option<Prior> {
    let file = report(dir)?;
    let limit = html_report::DEFAULT_MAX_REPORT_BYTES as u64;
    if file.metadata().ok()?.len() > limit {
        return None;
    }
    let mut html = String::new();
    file.take(limit + 1).read_to_string(&mut html).ok()?;
    if html.len() as u64 > limit {
        return None;
    }
    let (_, body) = html.rsplit_once(html_report::DATA_START)?;
    let input = body.strip_suffix("</script>\n</body></html>\n")?;
    let prior = serde_json::from_str::<Snapshot>(input).ok()?.review.alerts;
    (prior.items.len() <= alerts::LIMIT && prior.inbox.as_ref().is_none_or(|a| a.len() <= LIMIT))
        .then_some(prior)
}

fn unread(prior: Vec<Summary>, archive: &str, legacy: bool) -> Vec<Card> {
    let mut tasks = BTreeSet::new();
    prior
        .into_iter()
        .filter(|item| !item.read && !item.expected)
        .filter(|item| !matches!(item.risk.as_deref(), Some("low" | "normal" | "health")))
        .filter(|item| item.kind != "repeat" || item.task.is_none_or(|task| tasks.insert(task)))
        .map(|item| Card {
            id: String::new(),
            archive: archive.to_owned(),
            legacy,
            finding: item.id,
            name: item.name,
            kind: item.kind,
            high: item.high,
            last: item.last,
            read: false,
        })
        .collect()
}

pub(super) fn restore(output: &Path, previous: &Path, center: &mut alerts::Center) {
    let Some(base) = output.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let Some(name) = previous.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let Some(prior) = load(previous) else {
        center.archive_incomplete = true;
        return;
    };
    // The immediately preceding report already includes all older votes.
    center.feedback.restore(prior.feedback.totals);
    let mut cards = unread(prior.items, name, prior.inbox.is_none());
    if let Some(inbox) = prior.inbox {
        cards.extend(inbox.into_iter().filter(|c| !c.read));
    } else {
        // One-time upgrade from reports without an inbox. Recover the last
        // already-archived run too. An explicit [] prevents further imports.
        let older = std::fs::read_dir(parent)
            .into_iter()
            .flatten()
            .take(4096)
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.as_str() < name && valid_archive(base, n))
            .max();
        if let Some(older) = older {
            if let Some(old) = load(&parent.join(&older)) {
                if old.inbox.is_none() {
                    cards.extend(unread(old.items, &older, true));
                }
            }
        }
    }
    let mut valid = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for mut card in cards {
        if !valid_archive(base, &card.archive)
            || !*valid
                .entry(card.archive.clone())
                .or_insert_with(|| report(&parent.join(&card.archive)).is_some())
            || card.finding == 0
            || card.name.len() > 1024
            || !matches!(
                card.kind.as_str(),
                "sensitive"
                    | "linked"
                    | "outside"
                    | "peer"
                    | "repeat"
                    | "burst"
                    | "cpu"
                    | "memory"
                    | "edit"
            )
        {
            center.archive_incomplete = true;
            continue;
        }
        if !seen.insert((card.archive.clone(), card.finding)) {
            continue;
        }
        if center.inbox.len() == LIMIT {
            center.archive_incomplete = true;
            break;
        }
        card.id = format!("a{}", center.inbox.len() + 1);
        center.inbox.push(card);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::os::unix::fs::{symlink, OpenOptionsExt};

    fn write(root: &Path, stamp: &str, center: Value) -> PathBuf {
        let dir = root.join(format!("live-20261219-{stamp}-123456789"));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        for file in [monitor::LEASE, "index.html"] {
            File::options()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(dir.join(file))
                .unwrap();
        }
        let snapshot = json!({"review":{"alerts":center}});
        std::fs::write(
            dir.join("index.html"),
            format!(
                "{}{snapshot}</script>\n</body></html>\n",
                html_report::DATA_START
            ),
        )
        .unwrap();
        dir
    }

    #[test]
    fn feedback_restore_imports_only_the_latest_aggregates() {
        let root = tempfile::tempdir().unwrap();
        let totals = json!({"expected":4, "abnormal":3, "correct":1, "wrong":2});
        let snapshot = json!({"items":[],"inbox":[],"feedback":{
            "totals":totals, "entries":{"1":{"verdict":"expected","links":{}}}
        }});
        write(root.path(), "120000", snapshot.clone());
        let last = write(root.path(), "120001", snapshot);
        let mut c = alerts::Center::default();
        restore(&root.path().join("live"), &last, &mut c);
        assert_eq!(json!(c.feedback), json!({"totals":totals,"entries":{}}));
    }

    #[test]
    fn upgrade_brings_back_one_earlier_legacy_run_and_keeps_repeat_groups_distinct() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        let rows = [4, 3, 2].map(|id| {
            json!({
                "id":id, "task":7, "last":id, "kind":"repeat",
                "name":"agent","high":false,"read":id==4,"expected":false
            })
        });
        let old = json!({"items": rows});
        write(path, "120000", old.clone());
        write(path, "120001", old.clone());
        let latest = write(path, "120002", old);
        let output = path.join("live");
        let mut c = alerts::Center::default();
        restore(&output, &latest, &mut c);
        assert_eq!(c.unread(), (2, 0));
        assert_ne!(c.inbox[0].archive, c.inbox[1].archive);
        assert!(c.inbox[1].archive.contains("120001"));
        assert_eq!(c.inbox[1].finding, 3);
        assert_eq!(serde_json::to_value(&c.inbox[0]).unwrap()["legacy"], true);
        c.mark_all_read();
        let next = write(path, "120003", serde_json::to_value(&c).unwrap());
        let mut after = alerts::Center::default();
        restore(&output, &next, &mut after);
        assert_eq!(after.unread(), (0, 0));
    }

    #[test]
    fn policy_alerts_survive_but_quiet_records_never_resurface_as_unread() {
        let root = tempfile::tempdir().unwrap();
        let mut c = alerts::Center::default();
        c.add(alerts::Finding::new(1, "repeat", 1, "agent"));
        c.add(alerts::Finding::new(2, "outside", 1, "agent"));
        c.level(3, 1, "agent", "memory", 5000., 4096.);
        let id = c.add_edit(4, "codex", "Edit");
        c.edit_outcome(id, "failed");
        let archive = write(root.path(), "120000", serde_json::to_value(c).unwrap());
        let mut restored = alerts::Center::default();
        restore(&root.path().join("live"), &archive, &mut restored);
        assert_eq!(restored.unread(), (1, 1));
        assert_eq!(restored.inbox[0].kind, "edit");
        assert!(!restored.archive_incomplete);
        assert_eq!(restored.recent_high(5), 0);
    }

    #[test]
    fn full_inbox_favors_the_last_run_and_allows_one_mixed_acknowledgement() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        let mut previous = alerts::Center::default();
        let mut archive = None;
        for run in 0..3 {
            for index in 0..alerts::LIMIT {
                previous.add(alerts::Finding::new(index as i64, "peer", index, "agent"));
            }
            let dir = write(
                path,
                &format!("12000{run}"),
                serde_json::to_value(&previous).unwrap(),
            );
            let mut next = alerts::Center::default();
            restore(&path.join("live"), &dir, &mut next);
            archive = Some(dir);
            previous = next;
        }
        assert!(previous.archive_incomplete);
        assert_eq!(previous.inbox.len(), LIMIT);
        assert_eq!(
            previous.inbox[0].archive,
            archive.unwrap().file_name().unwrap().to_str().unwrap()
        );
        let mut ids: Vec<_> = previous.inbox.iter().map(|c| c.id.clone()).collect();
        for index in 0..alerts::LIMIT {
            previous.add(alerts::Finding::new(index as i64, "peer", index, "agent"));
            ids.push((index + 1).to_string());
        }
        assert_eq!(previous.unread().0, LIMIT + alerts::LIMIT);
        assert!(previous.mark_read(&ids.join(",")));
        assert_eq!(previous.unread(), (0, 0));
    }

    #[test]
    fn ignore_unsafe_and_missing_sources_and_invalid_reports() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        let valid = write(path, "120000", json!({"items":[]}));
        let alias = path.join("live-20261219-120001-123456789");
        symlink(&valid, &alias).unwrap();
        assert!(load(&alias).is_none());
        let bad = write(path, "120002", json!({"items":[]}));
        let index = bad.join("index.html");
        std::fs::remove_file(&index).unwrap();
        symlink(valid.join("index.html"), &index).unwrap();
        assert!(load(&bad).is_none());
        let names = [
            "../live-20261219-120000-123456789",
            "live-20261219-120001-123456789",
            "live-20261219-120002-123456789",
            "live-20261219-120003-123456789",
        ];
        let previous = write(
            path,
            "120004",
            json!({"items":[], "inbox":names.map(|name|json!({
                "archive":name,"finding":2,"id":"a1","high":true,"name":"agent","read":false,"kind":"cpu","last":10
            }))}),
        );
        let mut c = alerts::Center::default();
        restore(&path.join("live"), &previous, &mut c);
        assert!(c.archive_incomplete && c.inbox.is_empty());
        assert_eq!(c.unread(), (0, 0));
    }
}
