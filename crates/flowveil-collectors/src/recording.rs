// Licensed under the Apache License, Version 2.0.

//! Portable recording envelope. The digest detects accidental edits, not an
//! adversary capable of replacing both the events and this manifest.

use crate::{read_events_with_limits, CollectorError};
use chrono::{DateTime, Utc};
use flowveil_events::{limits::InputLimits, EventType, SecurityEvent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read};
use std::path::Path;

pub const MANIFEST_FILE: &str = "session.json";
pub const EVENTS_FILE: &str = "events.jsonl";
pub const COMMAND_COLLECTOR: &str = "linux.ptrace.command";
const MANIFEST_MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    Running,
    Exited,
    DurationLimit,
    Cancelled,
    TaskLimit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureSummary {
    pub collector: String,
    pub session_id: String,
    pub root_pid: u32,
    pub root_executable: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub stop_reason: StopReason,
    pub root_exit_code: Option<i32>,
    pub root_exit_signal: Option<i32>,
    pub events_emitted: u64,
    #[serde(default)]
    pub excluded_file_events: u64,
    pub metadata_failures: u64,
    pub tasks_observed: u64,
    pub elapsed_milliseconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordingLimits {
    pub duration_seconds: u64,
    pub max_tasks: usize,
    pub events: InputLimits,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordingManifest {
    pub format_version: String,
    pub scope: String,
    pub capture: CaptureSummary,
    pub limits: RecordingLimits,
    pub event_bytes: u64,
    pub event_sha256: String,
}

pub struct Recording {
    pub manifest: RecordingManifest,
    pub events: Vec<SecurityEvent>,
}

impl RecordingManifest {
    pub fn validate(&self) -> Result<(), CollectorError> {
        let capture = &self.capture;
        if self.format_version != "1.0"
            || self.scope != "command_and_descendants"
            || capture.collector != COMMAND_COLLECTOR
        {
            return Err(invalid("unsupported recording format, scope or collector"));
        }
        if capture.session_id.is_empty()
            || capture.session_id.len() > 128
            || !capture
                .session_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(invalid("invalid recording session ID"));
        }
        if capture.finished_at.is_none() || capture.stop_reason == StopReason::Running {
            return Err(invalid("recording has no terminal capture status"));
        }
        if capture.root_pid == 0
            || capture.root_executable.trim().is_empty()
            || capture.events_emitted == 0
            || capture.tasks_observed == 0
        {
            return Err(invalid(
                "recording is missing command or observation identity",
            ));
        }
        if capture.root_exit_code.is_some() == capture.root_exit_signal.is_some()
            || capture
                .root_exit_code
                .is_some_and(|code| !(0..=255).contains(&code))
            || capture
                .root_exit_signal
                .is_some_and(|signal| !(1..=64).contains(&signal))
        {
            return Err(invalid("recording has an invalid root command exit status"));
        }
        if self.limits.duration_seconds == 0
            || self.limits.duration_seconds > 3600
            || self.limits.max_tasks == 0
            || self.limits.max_tasks > 1024
            || self.limits.events.max_events == 0
            || self.limits.events.max_bytes == 0
            || self.limits.events.max_record_bytes == 0
            || capture.events_emitted > self.limits.events.max_events as u64
            || self.event_bytes == 0
            || self.event_bytes > self.limits.events.max_bytes as u64
        {
            return Err(invalid(
                "invalid recording budgets or observations exceed their declared budgets",
            ));
        }
        if self.event_sha256.len() != 64
            || !self
                .event_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(invalid("invalid recording SHA-256 digest"));
        }
        Ok(())
    }

    fn validate_events(&self, events: &[SecurityEvent]) -> Result<(), CollectorError> {
        if events.len() as u64 != self.capture.events_emitted {
            return Err(invalid("recording event count differs from its manifest"));
        }
        for (index, event) in events.iter().enumerate() {
            let source = event
                .source
                .as_ref()
                .ok_or_else(|| invalid("recording event has no source"))?;
            if source.collector != self.capture.collector
                || source.session_id != self.capture.session_id
                || source.synthetic
                || source.sequence != Some(index as u64 + 1)
            {
                return Err(invalid(
                    "recording provenance or sequence differs from its manifest",
                ));
            }
        }
        let first = events.first().ok_or_else(|| invalid("empty recording"))?;
        if first.event_type != EventType::ProcessExec
            || first.resource != self.capture.root_executable
            || first
                .process
                .as_ref()
                .is_none_or(|process| process.pid != self.capture.root_pid)
        {
            return Err(invalid("recording root process differs from its manifest"));
        }
        Ok(())
    }
}

pub fn read_recording(directory: &Path, limits: InputLimits) -> Result<Recording, CollectorError> {
    let mut encoded_manifest = Vec::new();
    open_regular(&directory.join(MANIFEST_FILE), "manifest")?
        .take(MANIFEST_MAX_BYTES as u64 + 1)
        .read_to_end(&mut encoded_manifest)?;
    if encoded_manifest.len() > MANIFEST_MAX_BYTES {
        return Err(invalid("recording manifest exceeds 64 KiB"));
    }
    let manifest: RecordingManifest = serde_json::from_slice(&encoded_manifest)
        .map_err(|error| invalid(&format!("invalid recording manifest: {error}")))?;
    manifest.validate()?;
    let file = open_regular(&directory.join(EVENTS_FILE), "events")?;
    let mut reader = DigestReader {
        reader: file,
        digest: Sha256::new(),
        bytes: 0,
    };
    let effective_limits = InputLimits {
        max_events: limits.max_events.min(manifest.limits.events.max_events),
        max_bytes: limits.max_bytes.min(manifest.limits.events.max_bytes),
        max_record_bytes: limits
            .max_record_bytes
            .min(manifest.limits.events.max_record_bytes),
    };
    let events = read_events_with_limits(BufReader::new(&mut reader), effective_limits)?;
    let digest = format!("{:x}", reader.digest.finalize());
    if reader.bytes != manifest.event_bytes || digest != manifest.event_sha256 {
        return Err(invalid(
            "recording events differ from their manifest length or SHA-256 digest",
        ));
    }
    manifest.validate_events(&events)?;
    Ok(Recording { manifest, events })
}

fn open_regular(path: &Path, label: &str) -> Result<File, CollectorError> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(invalid(&format!(
            "recording {label} must be a regular file"
        )));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO swapped in after the path check must not block open waiting
        // for a writer. Regular files ignore this flag; validate the actual
        // opened handle before reading either bundle component.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid(&format!(
            "recording {label} must be a regular file"
        )));
    }
    Ok(file)
}

struct DigestReader<R> {
    reader: R,
    digest: Sha256,
    bytes: u64,
}

impl<R: Read> Read for DigestReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let amount = self.reader.read(buffer)?;
        self.digest.update(&buffer[..amount]);
        self.bytes += amount as u64;
        Ok(amount)
    }
}

/// These limitations are part of the implemented collector's contract, rather
/// than arbitrary prose trusted from an imported manifest.
pub fn command_limitations() -> &'static [&'static str] {
    &[
        "Only the launched command and descendants are traced; pre-existing processes and the rest of the system are outside scope.",
        "Explicit CLONE_UNTRACED creation is unsupported and stops capture before that syscall resumes. This is not a sandbox: deliberately racing metadata or asking an existing service to launch work is outside the cleanup boundary.",
        "Supported file and IPv4/IPv6 socket syscalls are observed. mmap, io_uring, sendfile/splice, batched messages and unconnected receive endpoints are not covered.",
        "Concurrent descriptor or peer changes and unavailable metadata can omit observations; metadata_failures records detected omissions, not total loss.",
        "On kernels without thread pidfds, private thread descriptor tables or an exited group leader can prevent file/socket metadata observation.",
        "Byte counts are syscall return values, not proof of remote receipt or file-content transfer; encrypted traffic is not decrypted.",
        "Tracing changes timing and briefly duplicates file descriptors; timestamps are tracer observations, not a globally atomic target timeline.",
        "Capture is noninteractive: stdin is closed and command stdout/stderr go to the recorder's stderr. Job-control stops are unsupported.",
        "A recording digest checks file consistency, not authenticity. Zero findings or zero metadata failures does not establish safety or completeness.",
    ]
}

fn invalid(message: &str) -> CollectorError {
    CollectorError::Invalid(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowveil_events::{EventSource, Outcome, ProcessContext, SCHEMA_VERSION};
    use std::collections::BTreeMap;

    fn fixture(directory: &Path) -> RecordingManifest {
        let timestamp: DateTime<Utc> = "2026-11-13T00:00:00Z".parse().unwrap();
        let event = SecurityEvent {
            schema_version: SCHEMA_VERSION.into(),
            event_id: "ptrace:test:1".into(),
            timestamp,
            event_type: EventType::ProcessExec,
            application_id: "/fixture/true".into(),
            process_instance_id: "test:123:456".into(),
            resource: "/fixture/true".into(),
            source: Some(EventSource {
                collector: COMMAND_COLLECTOR.into(),
                session_id: "test".into(),
                sequence: Some(1),
                synthetic: false,
            }),
            process: Some(ProcessContext {
                pid: 123,
                executable: "/fixture/true".into(),
                parent_instance_id: None,
                user_id: Some(1000),
                started_at: None,
            }),
            outcome: Outcome::Success,
            attributes: BTreeMap::new(),
        };
        let mut data = serde_json::to_vec(&event).unwrap();
        data.push(b'\n');
        let manifest = RecordingManifest {
            format_version: "1.0".into(),
            scope: "command_and_descendants".into(),
            capture: CaptureSummary {
                collector: COMMAND_COLLECTOR.into(),
                session_id: "test".into(),
                root_pid: 123,
                root_executable: "/fixture/true".into(),
                started_at: timestamp,
                finished_at: Some(timestamp),
                stop_reason: StopReason::DurationLimit,
                root_exit_code: None,
                root_exit_signal: Some(9),
                events_emitted: 1,
                excluded_file_events: 0,
                metadata_failures: 2,
                tasks_observed: 1,
                elapsed_milliseconds: 1000,
            },
            limits: RecordingLimits {
                duration_seconds: 1,
                max_tasks: 128,
                events: InputLimits::default(),
            },
            event_bytes: data.len() as u64,
            event_sha256: format!("{:x}", Sha256::digest(&data)),
        };
        std::fs::write(directory.join(EVENTS_FILE), data).unwrap();
        save_manifest(directory, &manifest);
        manifest
    }

    fn save_manifest(directory: &Path, manifest: &RecordingManifest) {
        std::fs::write(
            directory.join(MANIFEST_FILE),
            serde_json::to_vec(manifest).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn portable_recording_preserves_cutoff_and_omissions_and_checks_both_files() {
        let directory = tempfile::tempdir().unwrap();
        let manifest = fixture(directory.path());
        let recording = read_recording(directory.path(), InputLimits::default()).unwrap();
        assert_eq!(recording.events.len(), 1);
        assert_eq!(
            recording.manifest.capture.stop_reason,
            StopReason::DurationLimit
        );
        assert_eq!(recording.manifest.capture.metadata_failures, 2);
        let events = std::fs::read(directory.path().join(EVENTS_FILE)).unwrap();
        let changed = String::from_utf8(events.clone())
            .unwrap()
            .replace("fixture/true", "fixture/fake");
        std::fs::write(directory.path().join(EVENTS_FILE), changed).unwrap();
        let error = read_recording(directory.path(), InputLimits::default())
            .err()
            .unwrap();
        assert!(error.to_string().contains("SHA-256"));
        std::fs::write(directory.path().join(EVENTS_FILE), events).unwrap();
        let mut changed = manifest.clone();
        changed.capture.session_id = "unrelated".into();
        save_manifest(directory.path(), &changed);
        let error = read_recording(directory.path(), InputLimits::default())
            .err()
            .unwrap();
        assert!(error.to_string().contains("provenance"));
        let mut changed = manifest.clone();
        changed.capture.events_emitted = 2;
        save_manifest(directory.path(), &changed);
        let error = read_recording(directory.path(), InputLimits::default())
            .err()
            .unwrap();
        assert!(error.to_string().contains("event count"));
        let mut changed = manifest;
        changed.capture.stop_reason = StopReason::Running;
        save_manifest(directory.path(), &changed);
        let error = read_recording(directory.path(), InputLimits::default())
            .err()
            .unwrap();
        assert!(error.to_string().contains("terminal"));
    }

    #[test]
    fn untrusted_manifest_never_increases_reader_budgets() {
        let directory = tempfile::tempdir().unwrap();
        fixture(directory.path());
        assert!(read_recording(
            directory.path(),
            InputLimits {
                max_bytes: 1,
                ..InputLimits::default()
            }
        )
        .is_err());
        std::fs::write(
            directory.path().join(MANIFEST_FILE),
            vec![b' '; MANIFEST_MAX_BYTES + 1],
        )
        .unwrap();
        let error = read_recording(directory.path(), InputLimits::default())
            .err()
            .unwrap();
        assert!(error.to_string().contains("64 KiB"));
    }

    #[cfg(unix)]
    #[test]
    fn bundle_components_reject_fifos_without_waiting_for_a_writer() {
        use std::ffi::CString;
        use std::io::Write;
        use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
        use std::sync::mpsc;
        use std::time::Duration;

        for name in [MANIFEST_FILE, EVENTS_FILE] {
            let directory = tempfile::tempdir().unwrap();
            fixture(directory.path());
            let path = directory.path().join(name);
            let original = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            let encoded = CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: this creates only a FIFO at a fresh temporary test path.
            assert_eq!(unsafe { libc::mkfifo(encoded.as_ptr(), 0o600) }, 0);
            let (done_tx, done_rx) = mpsc::channel();
            let rescue = std::thread::spawn(move || {
                if done_rx.recv_timeout(Duration::from_secs(1)).is_ok() {
                    return false;
                }
                // Release a regressed blocking reader so the test can fail
                // and clean up instead of hanging the test process indefinitely.
                let mut fifo = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path)
                    .unwrap();
                let _ = fifo.write_all(&original);
                true
            });
            let result = read_recording(directory.path(), InputLimits::default());
            let _ = done_tx.send(());
            assert!(!rescue.join().unwrap(), "blocked opening {name}");
            assert!(result.err().unwrap().to_string().contains("regular file"));
        }
    }
}
