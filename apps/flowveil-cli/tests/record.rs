// Licensed under the Apache License, Version 2.0.

#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    any(target_env = "gnu", target_env = "musl")
))]

use serde_json::Value;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_flowveil"))
        .args(args)
        .output()
        .unwrap()
}

fn success(args: &[&str]) -> Value {
    let output = run(args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn private(path: &Path, mode: u32) {
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        mode
    );
}

#[test]
fn records_private_events_and_preserves_session_status_after_filtering() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("sensitive");
    std::fs::write(&input, "PAYLOAD-MUST-NOT-BE-IN-RECORDING\n").unwrap();
    let capture = directory.path().join("capture");
    let capture_path = capture.to_str().unwrap();
    let result = run(&[
        "record",
        "--output",
        capture_path,
        "--format",
        "json",
        "--",
        "/bin/cat",
        input.to_str().unwrap(),
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let recorded: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(String::from_utf8_lossy(&result.stderr).contains("PAYLOAD-MUST-NOT-BE-IN-RECORDING"));
    assert_eq!(recorded["recording"]["capture"]["stop_reason"], "exited");
    assert_eq!(recorded["recording"]["capture"]["root_exit_code"], 0);
    private(&capture, 0o700);
    private(&capture.join("events.jsonl"), 0o600);
    private(&capture.join("session.json"), 0o600);
    let events = std::fs::read_to_string(capture.join("events.jsonl")).unwrap();
    let manifest = std::fs::read_to_string(capture.join("session.json")).unwrap();
    assert!(!events.contains("PAYLOAD-MUST-NOT-BE-IN-RECORDING"));
    assert!(!manifest.contains("PAYLOAD-MUST-NOT-BE-IN-RECORDING"));
    let audit = success(&[
        "audit",
        "--capture",
        capture_path,
        "--sensitive-path",
        input.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(audit["coverage"]["synthetic_events"], 0);
    assert_eq!(audit["coverage"]["recording"], recorded["recording"]);
    assert_eq!(audit["findings"].as_array().unwrap().len(), 0);
    let page = success(&[
        "timeline",
        "--capture",
        capture_path,
        "--app",
        "no-such-app",
        "--limit",
        "1",
        "--format",
        "json",
    ]);
    assert_eq!(page["events"].as_array().unwrap().len(), 0);
    assert_eq!(page["coverage"]["recording"], recorded["recording"]);
    // A valid JSONL edit still invalidates the bundle even when no event is in
    // the requested scope. Filtering must not hide incomplete/corrupt evidence.
    std::fs::write(capture.join("events.jsonl"), format!("{events}\n")).unwrap();
    let invalid = run(&[
        "audit",
        "--capture",
        capture_path,
        "--app",
        "no-such-app",
        "--format",
        "json",
    ]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("SHA-256"));
}

#[test]
fn budgets_startup_errors_and_existing_outputs_never_publish_or_overwrite() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("capture");
    let output_path = output.to_str().unwrap();
    for limits in [["--max-events", "1"], ["--max-bytes", "1"]] {
        let result = run(&[
            "record",
            "--output",
            output_path,
            limits[0],
            limits[1],
            "--format",
            "json",
            "--",
            "/bin/sleep",
            "10",
        ]);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(!output.exists());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }
    let result = run(&[
        "record",
        "--output",
        output_path,
        "--",
        "/flowveil/no-such-command",
    ]);
    assert_eq!(result.status.code(), Some(2));
    assert!(!output.exists());
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    std::fs::create_dir(&output).unwrap();
    std::fs::write(output.join("keep"), "original").unwrap();
    let marker = directory.path().join("must-not-run");
    let result = run(&[
        "record",
        "--output",
        output_path,
        "--",
        "/usr/bin/touch",
        marker.to_str().unwrap(),
    ]);
    assert_eq!(result.status.code(), Some(2));
    assert!(!marker.exists());
    assert_eq!(
        std::fs::read_to_string(output.join("keep")).unwrap(),
        "original"
    );
    let raced = directory.path().join("raced");
    let result = run(&[
        "record",
        "--output",
        raced.to_str().unwrap(),
        "--format",
        "json",
        "--",
        "/bin/sh",
        "-c",
        "mkdir \"$1\"; echo original > \"$1/keep\"",
        "sh",
        raced.to_str().unwrap(),
    ]);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(
        std::fs::read_to_string(raced.join("keep")).unwrap(),
        "original\n"
    );
    assert!(!raced.join("events.jsonl").exists());
    assert!(std::fs::read_dir(directory.path())
        .unwrap()
        .all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".flowveil-")));
}

#[test]
fn cancellation_deadline_and_nonzero_exit_are_explicit_in_published_recordings() {
    let directory = tempfile::tempdir().unwrap();
    let capture = directory.path().join("cancelled");
    let mut child = Command::new(env!("CARGO_BIN_EXE_flowveil"))
        .args(["record", "--output"])
        .arg(&capture)
        .args([
            "--duration",
            "10",
            "--format",
            "json",
            "--",
            "/bin/sh",
            "-c",
            "echo READY; exec /bin/sleep 10",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut ready = [0; 6];
    stderr.read_exact(&mut ready).unwrap();
    assert_eq!(&ready, b"READY\n");
    // SAFETY: this is the still-owned recorder process started above.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    let deadline = Instant::now() + Duration::from_secs(3);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("cancelled recorder did not terminate");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cancelled: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        cancelled["recording"]["capture"]["stop_reason"],
        "cancelled"
    );
    let audit = success(&[
        "audit",
        "--capture",
        capture.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(
        audit["coverage"]["recording"]["capture"]["stop_reason"],
        "cancelled"
    );
    let root_pid = cancelled["recording"]["capture"]["root_pid"]
        .as_u64()
        .unwrap();
    assert!(!Path::new(&format!("/proc/{root_pid}/exe")).exists());

    let capture = directory.path().join("deadline");
    let timed = success(&[
        "record",
        "--output",
        capture.to_str().unwrap(),
        "--duration",
        "1",
        "--format",
        "json",
        "--",
        "/bin/sleep",
        "10",
    ]);
    assert_eq!(
        timed["recording"]["capture"]["stop_reason"],
        "duration_limit"
    );
    assert_eq!(timed["recording"]["capture"]["root_exit_signal"], 9);
    let capture = directory.path().join("nonzero");
    let nonzero = success(&[
        "record",
        "--output",
        capture.to_str().unwrap(),
        "--format",
        "json",
        "--",
        "/bin/sh",
        "-c",
        "exit 7",
    ]);
    assert_eq!(nonzero["recording"]["capture"]["stop_reason"], "exited");
    assert_eq!(nonzero["recording"]["capture"]["root_exit_code"], 7);
}

#[test]
fn real_command_recordings_respect_open_modes_and_network_evidence() {
    use std::net::TcpListener;
    let directory = tempfile::tempdir().unwrap();
    let binary = directory.path().join("tracee");
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let built = Command::new(compiler)
        .args(["--edition=2021", "-O"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../crates/flowveil-collectors/tests/fixtures/tracee.rs"
        ))
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let input = directory.path().join("sensitive-input");
    let local_output = directory.path().join("local-output");
    let content = "LOCAL-TEST-DATA";
    std::fs::write(&input, content).unwrap();
    for mode in ["write_only", "path_only", "eof_read", "fresh", "existing"] {
        let read_capable = !matches!(mode, "write_only" | "path_only");
        let expected_body = if read_capable {
            content
        } else {
            "UNRELATED-NETWORK-DATA"
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let capture = directory.path().join(mode);
        let recorded = success(&[
            "record",
            "--output",
            capture.to_str().unwrap(),
            "--format",
            "json",
            "--",
            binary.to_str().unwrap(),
            mode,
            input.to_str().unwrap(),
            &endpoint,
            local_output.to_str().unwrap(),
        ]);
        assert_eq!(recorded["recording"]["capture"]["metadata_failures"], 0);
        let (mut received, _) = listener.accept().unwrap();
        received
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut body = String::new();
        received.read_to_string(&mut body).unwrap();
        assert_eq!(body, expected_body);
        let audit = success(&[
            "audit",
            "--capture",
            capture.to_str().unwrap(),
            "--sensitive-path",
            input.to_str().unwrap(),
            "--format",
            "json",
        ]);
        let findings = audit["findings"].as_array().unwrap();
        assert_eq!(
            findings
                .iter()
                .any(|finding| finding["rule_id"] == "FV-PRIV-002"),
            read_capable,
            "mode {mode}"
        );
        assert_eq!(
            findings
                .iter()
                .any(|finding| finding["rule_id"] == "FV-PRIV-001"),
            matches!(mode, "fresh" | "eof_read")
        );
        let timeline = success(&[
            "timeline",
            "--capture",
            capture.to_str().unwrap(),
            "--format",
            "json",
        ]);
        let events = timeline["events"].as_array().unwrap();
        let opened = events
            .iter()
            .find(|event| {
                event["resource"] == input.to_str().unwrap()
                    && event["attributes"]["operation"] == "open"
            })
            .unwrap();
        assert_eq!(opened["attributes"]["read_capable"], read_capable);
        assert_eq!(std::fs::read_to_string(&input).unwrap(), content);
        if mode == "eof_read" {
            assert!(events.iter().any(|event| {
                event["resource"] == input.to_str().unwrap()
                    && event["attributes"]["operation"] == "read"
                    && event["attributes"]["bytes_read"] == 0
            }));
        }
        for finding in findings {
            assert_eq!(finding["status"], "candidate");
            let access = events
                .iter()
                .find(|event| event["event_id"] == finding["evidence_event_ids"][0])
                .unwrap();
            assert_eq!(access["attributes"]["operation"], "read");
            assert!(access["attributes"]["bytes_read"].as_u64().unwrap() > 0);
            for id in finding["evidence_event_ids"].as_array().unwrap() {
                assert!(events.iter().any(|event| event["event_id"] == *id));
            }
        }
        let sent: u64 = events
            .iter()
            .filter(|event| {
                event["event_type"] == "network.transfer"
                    && event["attributes"]["direction"] == "outbound"
            })
            .map(|event| {
                assert_eq!(event["resource"], endpoint);
                event["attributes"]["bytes_sent"].as_u64().unwrap()
            })
            .sum();
        assert_eq!(sent, expected_body.len() as u64);
    }
}

#[test]
fn allowlisted_file_is_absent_from_a_valid_recording() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path().canonicalize().unwrap();
    let file = dir.join("excluded.txt");
    let keep = dir.join("excluded.txt.other");
    let rules = dir.join("rules.json");
    let dest = dir.join("capture");
    std::fs::write(&file, "skip").unwrap();
    std::fs::write(&keep, "show").unwrap();
    std::fs::write(&rules, serde_json::json!({"files":[file]}).to_string()).unwrap();
    let status = success(&[
        "record",
        "--output",
        dest.to_str().unwrap(),
        "--allowlist",
        rules.to_str().unwrap(),
        "--format",
        "json",
        "--",
        "/bin/cat",
        file.to_str().unwrap(),
        keep.to_str().unwrap(),
    ]);
    assert!(
        status["recording"]["capture"]["excluded_file_events"]
            .as_u64()
            .unwrap()
            >= 1
    );
    let content = std::fs::read_to_string(dest.join("events.jsonl")).unwrap();
    assert!(!content.contains(&format!("\"{}\"", file.display())));
    assert!(content.contains(keep.to_str().unwrap()));
    assert!(!std::fs::read_to_string(dest.join("session.json"))
        .unwrap()
        .contains(file.to_str().unwrap()));
    let audit = success(&[
        "audit",
        "--capture",
        dest.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(audit["coverage"]["observed_sequence_gaps"], 0);
    assert_eq!(
        audit["coverage"]["recording"]["capture"]["excluded_file_events"],
        status["recording"]["capture"]["excluded_file_events"]
    );
}
