// Licensed under the Apache License, Version 2.0.

//! Optional write-only channel for exact exclusions, alert feedback, read marks and notifications.
//! Requests contain a per-run nonce and a fixed action, never a raw path.
use super::*;
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const MAX_RULES: usize = 512;
type Rules = BTreeMap<String, i64>;

#[derive(Default, PartialEq, serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Store {
    flowveil_exact_v1: Rules,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    expected_launches: Rules,
}

#[derive(Serialize)]
pub(super) struct Controls {
    pub port: u16,
    pub nonce: String,
    pub rules: Rules,
    pub expected: Rules,
}

pub(super) struct Trust {
    path: PathBuf,
    listener: TcpListener,
    pub controls: Controls,
}

pub(super) fn exact(executable: &str, path: &str) -> Option<String> {
    // The snapshot parser renders malformed bytes with a replacement codepoint.
    // An ambiguous spelling must never become a persistent exclusion.
    [executable, path]
        .iter()
        .all(|s| {
            s.starts_with('/')
                && !s.contains(char::REPLACEMENT_CHARACTER)
                && !s[1..]
                    .split('/')
                    .any(|part| matches!(part, "" | "." | ".."))
        })
        .then(|| key(executable, path))
}

fn key(executable: &str, path: &str) -> String {
    format!(
        "{:x}",
        Sha256::new()
            .chain_update(executable)
            .chain_update([0])
            .chain_update(path)
            .finalize()
    )
}

fn load(path: &Path) -> Result<Store> {
    let m = path.symlink_metadata()?;
    if !m.is_file() || m.permissions().mode() & 0o077 != 0 || m.len() > 98304 {
        return Err("trust store must be a private regular file under 96 KiB".into());
    }
    let store: Store = serde_json::from_slice(&std::fs::read(path)?)?;
    if store.flowveil_exact_v1.len() > MAX_RULES
        || store.expected_launches.len() > 128
        || store
            .flowveil_exact_v1
            .keys()
            .chain(store.expected_launches.keys())
            .any(|k| k.len() != 64 || !k.bytes().all(|v| v.is_ascii_hexdigit()))
    {
        return Err("invalid trust store".into());
    }
    Ok(store)
}

fn save(path: &Path, store: &Store, create: bool) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer(&mut tmp, store)?;
    tmp.as_file().sync_all()?;
    if create {
        tmp.persist_noclobber(path)?;
    } else {
        tmp.persist(path)?;
    }
    Ok(())
}

struct LimitedRead<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}
impl Read for LimitedRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.read(buf)
    }
}

impl Trust {
    pub fn new(path: PathBuf) -> Result<Self> {
        let path = std::env::current_dir()?.join(path);
        if !path.try_exists()? {
            save(&path, &Store::default(), true)?;
        }
        let store = load(&path)?;
        let mut bytes = [0; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        Ok(Self {
            path,
            listener,
            controls: Controls {
                port,
                nonce: format!("{:x}", Sha256::digest(bytes)),
                rules: store.flowveil_exact_v1,
                expected: store.expected_launches,
            },
        })
    }

    fn change(&mut self, request: &str, eligible: impl Fn(&str, &str) -> bool) -> Result<()> {
        let mut parts = request.split(' ');
        let (Some(nonce), Some(action), Some(id), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("bad request".into());
        };
        if nonce != self.controls.nonce || id.len() != 64 {
            return Err("bad token".into());
        }
        let mut store = load(&self.path)?;
        if store.flowveil_exact_v1 != self.controls.rules
            || store.expected_launches != self.controls.expected
        {
            return Err("trust store changed".into());
        }
        let rules = &mut store.flowveil_exact_v1;
        let expected = &mut store.expected_launches;
        let now = chrono::Utc::now().timestamp_millis();
        match action {
            "trust" if rules.len() < MAX_RULES && eligible(action, id) => {
                rules.insert(id.into(), now);
            }
            "undo" if rules.contains_key(id) => {
                rules.remove(id);
            }
            "expect" if expected.len() < 128 && eligible(action, id) => {
                expected.insert(id.into(), now);
            }
            "forget" if expected.contains_key(id) => {
                expected.remove(id);
            }
            _ => return Err("unknown rule".into()),
        }
        save(&self.path, &store, false)?;
        self.controls.rules = store.flowveil_exact_v1;
        self.controls.expected = store.expected_launches;
        Ok(())
    }

    // A bounded read prevents an idle local client from blocking collection.
    fn request(stream: &mut TcpStream, port: u16) -> Option<String> {
        stream
            .set_read_timeout(Some(Duration::from_millis(150)))
            .ok()?;
        let input = LimitedRead {
            stream,
            deadline: Instant::now() + Duration::from_millis(200),
        };
        let mut reader = BufReader::new(input.take(8192));
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        if line != "POST /rule HTTP/1.1\r\n" {
            return None;
        }
        let mut length = None;
        let mut host = false;
        let mut origin = false;
        loop {
            line.clear();
            if reader.read_line(&mut line).ok()? == 0 {
                return None;
            }
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':')?;
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "content-length" if length.is_none() => length = Some(value.parse::<usize>().ok()?),
                "host" if !host && value == format!("127.0.0.1:{port}") => host = true,
                "origin" if !origin && value == "null" => origin = true,
                "transfer-encoding" | "host" | "origin" | "content-length" => return None,
                _ => (),
            }
        }
        let length = length?;
        // Nonce and " read ", up to 100 numeric IDs plus 256 archive IDs (a1..a256).
        const MAX_READ: usize = 69 + 21 * alerts::LIMIT + 5 * inbox::LIMIT;
        if !host || !origin || !(71..=MAX_READ).contains(&length) {
            return None;
        }
        // Longest feedback action contains a 20-digit finding ID.
        const MAX_FEEDBACK: usize = 64 + " feedback ".len() + 20 + " verdict abnormal".len();
        let mut body = vec![0; length];
        reader.read_exact(&mut body).ok()?;
        let body = String::from_utf8(body).ok()?;
        (matches!(length, 81 | 82 | 130..=140)
            || body.get(64..70) == Some(" read ")
            || (length <= MAX_FEEDBACK && body.get(64..74) == Some(" feedback ")))
        .then_some(body)
    }

    pub fn poll(&mut self, tracker: &mut review::Tracker) -> bool {
        let Ok((mut stream, _)) = self.listener.accept() else {
            return false;
        };
        let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));
        let changed = Self::request(&mut stream, self.controls.port).is_some_and(|s| {
            if let Some(request) = s
                .strip_prefix(&self.controls.nonce)
                .and_then(|tail| tail.strip_prefix(" feedback "))
            {
                return tracker.view.alerts.rate(request, &tracker.view.prompts);
            }
            if let Some(ids) = s
                .strip_prefix(&self.controls.nonce)
                .and_then(|tail| tail.strip_prefix(" read "))
            {
                return tracker.view.alerts.mark_read(ids);
            }
            if let Some(mode) = s
                .strip_prefix(&self.controls.nonce)
                .and_then(|tail| tail.strip_prefix(" notifications "))
            {
                let cmd = match mode {
                    "on" => b'+',
                    "off" => b'-',
                    _ => return false,
                };
                tracker.view.alerts.notifications.control(cmd);
                return true;
            }
            self.change(&s, |action, id| match action {
                "expect" => tracker.view.alerts.can_expect(id),
                "trust" => tracker.eligible(id),
                _ => false,
            })
            .is_ok()
        });
        let status = if changed {
            "204 No Content"
        } else {
            "403 Forbidden"
        };
        let _=write!(stream,"HTTP/1.1 {status}\r\nAccess-Control-Allow-Origin: null\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn feedback_control_checks_run_and_keeps_rules_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        let mut t = Trust::new(path.clone()).unwrap();
        let mut tracker = review::Tracker::new(vec![], None, vec![]).unwrap();
        tracker
            .view
            .alerts
            .add(alerts::Finding::new(1, "peer", 1, "app"));
        let before = std::fs::read(&path).unwrap();
        let port = t.controls.port;
        let nonce = t.controls.nonce.clone();
        for (prefix, args, expected) in [
            ("x".repeat(64), "1 verdict abnormal", false),
            (nonce.clone(), "a1 verdict expected", false),
            (nonce.clone(), "1 0 correct", false),
            (nonce.clone(), "1 verdict expected", true),
            (nonce, "1 verdict clear", true),
        ] {
            let body = format!("{prefix} feedback {args}");
            let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(client, "POST /rule HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            assert_eq!(t.poll(&mut tracker), expected, "{args}");
        }
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[test]
    fn launch_expectations_survive_restart_and_never_exclude_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        let mut t = Trust::new(path.clone()).unwrap();
        let id = "a".repeat(64);
        let file = "b".repeat(64);
        t.change(&format!("{} trust {file}", t.controls.nonce), |kind, _| {
            kind == "trust"
        })
        .unwrap();
        let request = format!("{} expect {id}", t.controls.nonce);
        assert!(t.change(&request, |_, _| false).is_err());
        t.change(&request, |kind, key| kind == "expect" && key == id)
            .unwrap();
        let mut other = Trust::new(path.clone()).unwrap();
        assert!(other.controls.expected.contains_key(&id));
        assert_eq!(other.controls.rules.len(), 1);
        assert!(other.controls.rules.contains_key(&file));
        assert!(other.change(&request, |_, _| true).is_err());
        other
            .change(&format!("{} forget {id}", other.controls.nonce), |_, _| {
                false
            })
            .unwrap();
        assert!(t
            .change(&format!("{} undo {file}", t.controls.nonce), |_, _| false)
            .is_err());
        let stored = load(&path).unwrap();
        assert!(stored.expected_launches.is_empty());
        assert!(stored.flowveil_exact_v1.contains_key(&file));
    }

    #[test]
    fn only_observed_pairs_can_be_saved_and_revoked() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("private.json");
        let mut t = Trust::new(path.clone()).unwrap();
        let id = key("/app/helper", "/work/test.txt");
        assert_eq!(exact("/app/helper", "/work/test.txt"), Some(id.clone()));
        assert!(exact("/app/helper", "/work/�").is_none());
        assert!(exact("helper", "/work/test.txt").is_none());
        let request = format!("{} trust {id}", t.controls.nonce);
        assert!(t.change(&request, |_, _| false).is_err());
        assert!(t.change(&format!("wrong trust {id}"), |_, _| true).is_err());
        t.change(&request, |_, candidate| candidate == id).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("test.txt"));
        let mut reopened = Trust::new(path.clone()).unwrap();
        assert!(reopened.controls.rules.contains_key(&id));
        assert!(!reopened
            .controls
            .rules
            .contains_key(&key("/other/helper", "/work/test.txt")));
        assert!(reopened.change(&request, |_, _| true).is_err());
        reopened
            .change(&format!("{} undo {id}", reopened.controls.nonce), |_, _| {
                false
            })
            .unwrap();
        assert!(load(&path).unwrap().flowveil_exact_v1.is_empty());
    }
}
