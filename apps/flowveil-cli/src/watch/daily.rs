// Licensed under the Apache License, Version 2.0.

// Bounded local calendar aggregates. No paths, addresses, PIDs or control data.
use super::*;
use chrono::{Local, NaiveDate, Timelike};
use serde::Deserialize;
use std::os::unix::fs::PermissionsExt;

const MAX_APPS: usize = 32;
const MAX_BYTES: u64 = 1024 * 1024;
type Counts = [u64; 4]; // programs, outside paths, loopback peers, other peers

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Day {
    first: i64,
    last: i64,
    samples: u64,
    partial: u64,
    failed: u64,
    pub gaps: bool,
    // Older days counted idle applications and errors together. Preserve
    // these separately because they cannot be reclassified after the fact.
    missed: u64,
    #[serde(default)]
    idle_samples: u64,
    #[serde(default)]
    issue_samples: u64,
    #[serde(default)]
    wakeups: u64,
    #[serde(default)]
    temp_or_cache: u64,
    matches: u64,
    linked: u64,
    scans: [u64; 24],
    hours: [Counts; 24],
    apps: BTreeMap<String, Counts>,
    // Optional migration of older aggregate-only summaries. These discoveries
    // have no retained hour, app or loopback classification.
    #[serde(default)]
    recovered: bool,
    #[serde(default)]
    unassigned: [u64; 3],
}

impl Day {
    pub fn signal(&mut self, before: (u64, u64), after: (u64, u64)) {
        self.matches += after.0.saturating_sub(before.0);
        self.linked += after.1.saturating_sub(before.1);
    }

    pub fn app(&mut self, name: &str) -> String {
        let key =
            if self.apps.contains_key(name) || (self.apps.len() < MAX_APPS && name.len() <= 256) {
                name
            } else {
                "Other applications"
            };
        self.apps.entry(key.to_owned()).or_default();
        key.into()
    }

    pub fn discovery(&mut self, hour: usize, app: &str, kind: &str, resource: &str) {
        let index = match kind {
            "program" => 0,
            "outside" => {
                let path = resource
                    .strip_prefix("/private/")
                    .unwrap_or_else(|| resource.trim_start_matches('/'));
                if ["tmp/", "var/tmp/", "var/folders/", "Library/Caches/"]
                    .iter()
                    .any(|root| path.starts_with(root))
                    || path
                        .strip_prefix("Users/")
                        .and_then(|p| p.split_once('/'))
                        .is_some_and(|(_, p)| p.starts_with("Library/Caches/"))
                {
                    self.temp_or_cache += 1;
                }
                1
            }
            "peer"
                if resource
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|p| p.ip().is_loopback()) =>
            {
                2
            }
            "peer" => 3,
            _ => unreachable!(),
        };
        self.apps.get_mut(app).unwrap()[index] += 1;
        self.hours[hour][index] += 1;
    }

    fn valid(&self) -> bool {
        let mut counts = [
            self.samples,
            self.partial,
            self.failed,
            self.missed,
            self.idle_samples,
            self.issue_samples,
            self.wakeups,
            self.matches,
            self.temp_or_cache,
            self.linked,
        ]
        .into_iter()
        .chain(self.scans)
        .chain(self.unassigned)
        .chain(self.hours.into_iter().flatten())
        .chain(self.apps.values().flatten().copied());
        self.apps.len() <= MAX_APPS + 1
            && self.apps.keys().all(|n| n.len() <= 256 && !n.contains('/'))
            && self.first <= self.last
            && self.linked <= self.matches
            && counts.all(|v| v < 1_000_000_000_000)
            && (self.scans.iter().sum::<u64>() == self.samples
                || (self.recovered && self.scans.iter().sum::<u64>() <= self.samples))
            && self.temp_or_cache <= self.hours.iter().map(|h| h[1]).sum::<u64>()
            && (0..4).all(|i| {
                self.hours.iter().map(|h| h[i]).sum::<u64>()
                    == self.apps.values().map(|a| a[i]).sum::<u64>()
            })
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
    flowveil_daily_v1: BTreeMap<NaiveDate, Day>,
}

#[derive(Default)]
pub(super) struct Journal {
    store: Store,
    path: Option<PathBuf>,
    written: Option<i64>,
    pub ready: bool,
}

fn local(at: i64) -> chrono::DateTime<Local> {
    chrono::DateTime::from_timestamp_millis(at)
        .unwrap()
        .with_timezone(&Local)
}

impl Journal {
    pub fn open(path: PathBuf) -> Result<Self> {
        let path = std::env::current_dir()?.join(path);
        let store = if path.try_exists()? {
            let m = path.symlink_metadata()?;
            if !m.is_file() || m.permissions().mode() & 0o077 != 0 || m.len() > MAX_BYTES {
                return Err("daily store must be an owner-only regular file under 1 MiB".into());
            }
            let s: Store = serde_json::from_slice(&std::fs::read(&path)?)?;
            if s.flowveil_daily_v1.len() > 7 || !s.flowveil_daily_v1.values().all(Day::valid) {
                return Err("invalid daily store".into());
            }
            s
        } else {
            let s = Store::default();
            let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
            serde_json::to_writer(&mut tmp, &s)?;
            tmp.persist_noclobber(&path)?;
            s
        };
        Ok(Self {
            path: Some(path),
            store,
            ..Self::default()
        })
    }

    pub fn sample(&mut self, at: i64, partial: bool, continuous: bool) -> (&mut Day, usize) {
        let (day, hour) = self.day(at);
        day.gaps |= partial || (day.samples > 0 && !continuous);
        if partial {
            day.partial += 1;
        } else {
            day.samples += 1;
            day.scans[hour] += 1;
        }
        (day, hour)
    }

    pub fn targets(&mut self, at: i64, statuses: &[targets::Status], woke: bool) {
        let day = self.day(at).0;
        day.wakeups += u64::from(woke);
        if statuses.iter().any(targets::Status::warning) {
            day.issue_samples += 1;
        } else if statuses.iter().any(|s| !s.active) {
            day.idle_samples += 1;
        }
    }

    pub fn failure(&mut self, at: i64) {
        let (day, _) = self.day(at);
        day.failed += 1;
        day.gaps = true;
    }

    fn trim(&mut self, today: NaiveDate) {
        self.store
            .flowveil_daily_v1
            .retain(|date, _| (0..7).contains(&(today - *date).num_days()));
    }

    fn day(&mut self, at: i64) -> (&mut Day, usize) {
        let now = local(at);
        let date = now.date_naive();
        self.trim(date);
        let day = self
            .store
            .flowveil_daily_v1
            .entry(date)
            .or_insert_with(|| Day {
                first: at,
                last: at,
                ..Day::default()
            });
        day.first = day.first.min(at);
        day.last = day.last.max(at);
        (day, now.hour() as usize)
    }

    fn save(&self) -> Result<()> {
        if let Some(path) = &self.path {
            let mut temp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
            serde_json::to_writer(&mut temp, &self.store)?;
            temp.as_file().sync_all()?;
            temp.persist(path)?;
        }
        Ok(())
    }

    pub fn publish(&mut self, at: i64, force: bool, dashboard: &Dashboard) {
        let minute = at.div_euclid(60000);
        if !force && self.written == Some(minute) {
            return;
        }
        let today = local(at).date_naive();
        self.trim(today);
        self.written = Some(minute);
        let saved = self.save().is_ok();
        let data = serde_json::json!({
            "days": self.store.flowveil_daily_v1,
            "today":today,"yesterday":today.pred_opt(),"generated":at,
            "persistent":self.path.is_some(),"save_failed":!saved
        });
        // Reporting must never stop the collector.
        self.ready = dashboard.daily(&data).is_ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(day: u32) -> i64 {
        Local
            .with_ymd_and_hms(2026, 1, day, 12, 0, 0)
            .single()
            .unwrap()
            .timestamp_millis()
    }

    #[test]
    fn rolls_by_local_date_keeps_seven_days_and_saves_aggregates_only() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("daily.json");
        let mut j = Journal::open(path.clone()).unwrap();
        for i in 1..=8 {
            let (day, h) = j.sample(at(i), false, false);
            let app = day.app("Agent");
            for _ in 0..125 {
                day.discovery(h, &app, "outside", "/private/token.env");
            }
            day.discovery(h, &app, "outside", "/private/var/folders/one");
            day.discovery(h, &app, "outside", "/Users/demo/Library/Caches/a");
            day.discovery(h, &app, "peer", "[::1]:45678");
            day.discovery(h, &app, "peer", "192.0.2.1:443");
            day.discovery(h, &app, "program", "/bin/helper");
            day.signal((1, 0), (2, 1));
        }
        j.save().unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        for secret in ["/private/", "/bin/", "192.0.2.1", "45678"] {
            assert!(!raw.contains(secret));
        }
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let mut j = Journal::open(path).unwrap();
        let days = &j.store.flowveil_daily_v1;
        assert_eq!(days.len(), 7);
        assert!(!days.contains_key(&local(at(1)).date_naive()));
        let y = &days[&local(at(7)).date_naive()];
        assert_eq!((y.samples, y.matches, y.linked), (1, 1, 1));
        assert_eq!(y.hours[12], [1, 127, 1, 1]);
        assert_eq!(y.temp_or_cache, 2);
        j.failure(at(8) + 1000);
        let selection = targets::Selection::default().resolve(
            &BTreeSet::from(["/bin/sh".into()]),
            false,
            &Processes::new(),
        );
        j.targets(at(8) + 2000, &selection.status, true);
        let (day, _) = j.sample(at(8) + 2000, false, false);
        assert!(day.gaps);
        assert_eq!(
            (
                day.samples,
                day.failed,
                day.missed,
                day.idle_samples,
                day.issue_samples
            ),
            (2, 1, 0, 1, 0)
        );
        let broken = targets::Selection::default().resolve(
            &BTreeSet::from(["/nonexistent/flowveil-test-target".into()]),
            false,
            &Processes::new(),
        );
        j.targets(at(8) + 3000, &broken.status, false);
        let (day, _) = j.sample(at(8) + 3000, false, true);
        assert_eq!(
            (day.idle_samples, day.issue_samples, day.wakeups),
            (1, 1, 1)
        );
    }

    #[test]
    fn rejects_other_files_and_public_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Journal::open(path.clone()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        std::fs::write(&path, br#"{"flowveil_daily_v1":{}}"#).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Journal::open(path).is_err());
    }
}
