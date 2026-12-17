// Licensed under the Apache License, Version 2.0.

//! Separate from raw event history. Only digests and minute-sampled counts
//! enter this store. All targets in one snapshot are committed together.
use crate::{StorageError, DEFAULT_MAX_DB_BYTES};
use rusqlite::{params, Connection, OpenFlags};
use std::path::Path;

const APP_ID: i32 = 0x46564231;
pub struct BaselineStore(Connection);

#[derive(Default)]
pub struct Observation {
    pub agent: [u8; 32],
    pub counts: [usize; 3],
    pub keys: Vec<[u8; 32]>,
}

#[derive(Default)]
pub struct Average {
    pub samples: usize,
    pub days: usize,
    pub mean: [f64; 3],
}

pub struct Comparison {
    pub week: Average,
    pub month: Average,
    pub new: Vec<usize>,
}

impl BaselineStore {
    pub fn open(path: Option<&Path>) -> Result<Self, StorageError> {
        let (db, create) = if let Some(path) = path {
            // macOS maps /var to /private/var. Resolve parents while keeping
            // the database itself subject to SQLite's NOFOLLOW check.
            let path = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()?
                .join(path.file_name().ok_or(StorageError::NotFlowveil)?);
            let mut options = std::fs::OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let create = match options.open(&path) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(e) => return Err(e.into()),
            };
            let meta = path.symlink_metadata()?;
            if !meta.is_file() || meta.len() > DEFAULT_MAX_DB_BYTES {
                return Err(StorageError::NotFlowveil);
            }
            #[cfg(unix)]
            if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
                return Err(StorageError::Query("baseline must be owner-only".into()));
            }
            (
                Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )?,
                create,
            )
        } else {
            (Connection::open_in_memory()?, true)
        };
        db.busy_timeout(std::time::Duration::from_millis(250))?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")?;
        if !create
            && db.pragma_query_value(None, "application_id", |row| row.get::<_, i32>(0))? != APP_ID
        {
            return Err(StorageError::Query("unrecognized baseline database".into()));
        }
        let page: u64 = db.pragma_query_value(None, "page_size", |row| row.get(0))?;
        db.pragma_update(None, "max_page_count", DEFAULT_MAX_DB_BYTES / page)?;
        if create {
            db.execute_batch("BEGIN;
              CREATE TABLE seen(agent BLOB, token BLOB, day INTEGER, PRIMARY KEY(agent,token)) WITHOUT ROWID;
              CREATE INDEX expiry ON seen(day);
              CREATE TABLE daily(agent BLOB, day INTEGER, last_min INTEGER, n INTEGER,
                processes INTEGER, files INTEGER, peers INTEGER, PRIMARY KEY(agent,day)) WITHOUT ROWID;")?;
            db.pragma_update(None, "application_id", APP_ID)?;
            db.execute_batch("COMMIT;")?;
        }
        Ok(Self(db))
    }

    pub fn observe(
        &mut self,
        minute: i64,
        groups: &[Observation],
    ) -> Result<Vec<Comparison>, StorageError> {
        let day = minute.div_euclid(1440);
        let tx = self.0.transaction()?;
        tx.execute("DELETE FROM seen WHERE day < ?1", [day - 29])?;
        tx.execute("DELETE FROM daily WHERE day < ?1", [day - 29])?;
        let mut result = Vec::with_capacity(groups.len());
        for group in groups {
            let agent = &group.agent;
            let known: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM daily WHERE agent=?1)",
                [agent],
                |row| row.get(0),
            )?;
            let mut new = Vec::new();
            let mut insert = tx.prepare_cached("INSERT OR IGNORE INTO seen VALUES(?1,?2,?3)")?;
            let mut refresh =
                tx.prepare_cached("UPDATE seen SET day=?3 WHERE agent=?1 AND token=?2 AND day<?3")?;
            for (i, key) in group.keys.iter().enumerate() {
                if insert.execute(params![agent, key, day])? == 0 {
                    refresh.execute(params![agent, key, day])?;
                } else if known {
                    new.push(i);
                }
            }
            let [processes, files, peers] = group.counts;
            tx.execute(
                "INSERT INTO daily VALUES(?1,?2,?3,1,?4,?5,?6)
              ON CONFLICT(agent,day) DO UPDATE SET last_min=?3,n=n+1,
              processes=processes+?4,files=files+?5,peers=peers+?6 WHERE last_min<?3",
                params![agent, day, minute, processes, files, peers],
            )?;
            let average = |days: i64| {
                tx.query_row(
                    "SELECT COUNT(*),SUM(n),SUM(processes)*1.0/SUM(n),
                     SUM(files)*1.0/SUM(n),SUM(peers)*1.0/SUM(n)
                     FROM daily WHERE agent=?1 AND day BETWEEN ?2 AND ?3",
                    params![agent, day - days + 1, day],
                    |row| {
                        Ok(Average {
                            days: row.get(0)?,
                            samples: row.get(1)?,
                            mean: [row.get(2)?, row.get(3)?, row.get(4)?],
                        })
                    },
                )
            };
            result.push(Comparison {
                week: average(7)?,
                month: average(30)?,
                new,
            });
        }
        tx.commit()?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(agent: u8, count: usize, token: u8) -> Observation {
        Observation {
            agent: [agent; 32],
            counts: [count, 1, 0],
            keys: vec![[token; 32]],
        }
    }

    #[test]
    fn separates_agents_seeds_once_and_expires_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baseline.sqlite");
        let mut store = BaselineStore::open(Some(&path)).unwrap();
        let at = 1440 * 100;
        let first = store.observe(at, &[input(1, 2, 10)]).unwrap();
        assert!(first[0].new.is_empty());
        assert_eq!(first[0].week.samples, 1);
        let second = store
            .observe(at, &[input(1, 10, 11), input(2, 1, 11)])
            .unwrap();
        assert_eq!(second[0].new, [0]);
        assert!(second[1].new.is_empty());
        assert_eq!(second[0].week.samples, 1);
        drop(store);
        let mut store = BaselineStore::open(Some(&path)).unwrap();
        let next = store.observe(at + 1440 * 8, &[input(1, 6, 11)]).unwrap();
        assert!(next[0].new.is_empty());
        assert_eq!(next[0].week.mean[0], 6.0);
        assert_eq!(next[0].month.mean[0], 4.0);
        let later = store.observe(at + 1440 * 31, &[input(1, 4, 10)]).unwrap();
        assert_eq!(later[0].new, [0]);
        assert_eq!(later[0].month.samples, 2);
    }

    #[test]
    fn refuses_unrelated_files() {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), b"other").unwrap();
        assert!(BaselineStore::open(Some(f.path())).is_err());
        assert_eq!(std::fs::read(f.path()).unwrap(), b"other");
    }
}
