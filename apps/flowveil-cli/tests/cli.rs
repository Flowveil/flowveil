// Licensed under the Apache License, Version 2.0.

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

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

fn sample() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../samples/synthetic-events.jsonl")
        .to_str()
        .unwrap()
        .into()
}

#[test]
fn finding_data_limits_fail_before_emitting_or_publishing_a_report() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("events.jsonl");
    let destination = directory.path().join("report.html");
    let mut events: Vec<Value> = std::fs::read_to_string(sample())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    events.truncate(2);
    events[0]["event_id"] = serde_json::json!("a".repeat(64 * 1024));
    std::fs::write(
        &input,
        events
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    for mode in ["audit", "report"] {
        let mut args = vec![
            mode,
            "--events",
            input.to_str().unwrap(),
            "--max-finding-bytes",
            "65536",
            "--format",
            "json",
        ];
        if mode == "report" {
            args.extend(["--output", destination.to_str().unwrap()]);
        }
        let result = run(&args);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("finding data limit"));
        assert!(!destination.exists());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }
    let report = success(&[
        "audit",
        "--events",
        input.to_str().unwrap(),
        "--max-finding-bytes",
        "131072",
        "--format",
        "json",
    ]);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
}

#[test]
fn ingest_audit_and_timeline_round_trip() {
    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("events.sqlite");
    let db = db.to_str().unwrap();
    let imported = success(&[
        "ingest",
        "--events",
        &sample(),
        "--db",
        db,
        "--format",
        "json",
    ]);
    assert_eq!(imported["events_inserted"], 3);
    assert_eq!(
        success(&[
            "ingest",
            "--events",
            &sample(),
            "--db",
            db,
            "--format",
            "json"
        ])["events_inserted"],
        0
    );
    let file_report = success(&["audit", "--events", &sample(), "--format", "json"]);
    let db_report = success(&["audit", "--db", db, "--format", "json"]);
    assert_eq!(file_report, db_report);
    assert_eq!(db_report["findings"].as_array().unwrap().len(), 1);
    let timeline = success(&[
        "timeline",
        "--db",
        db,
        "--app",
        "com.example.editor",
        "--limit",
        "1",
        "--format",
        "json",
    ]);
    assert_eq!(timeline["total_events"], 2);
    assert_eq!(timeline["truncated"], true);
    assert_eq!(timeline["events"][0]["event_id"], "evt-01");
}

#[test]
fn invalid_or_conflicting_sources_fail_and_do_not_create_a_database() {
    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("missing.sqlite");
    let db = db.to_str().unwrap();
    assert_eq!(run(&["audit", "--db", db]).status.code(), Some(2));
    assert!(!Path::new(db).exists());
    assert_eq!(
        run(&["audit", "--events", &sample(), "--db", db])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(&["audit", "--events", &sample(), "--window", "0"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(run(&["demo", "--events", &sample()]).status.code(), Some(2));
    let malformed = directory.path().join("bad.jsonl");
    let fixture = std::fs::read_to_string(sample()).unwrap();
    std::fs::write(&malformed, format!("{fixture}\nnot-json")).unwrap();
    assert_eq!(
        run(&[
            "ingest",
            "--events",
            malformed.to_str().unwrap(),
            "--db",
            db
        ])
        .status
        .code(),
        Some(2)
    );
    assert!(!Path::new(db).exists());
}

#[test]
fn normalization_is_atomic_private_and_never_overwrites() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("normalized.jsonl");
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/synthetic-eslogger.json");
    let args = [
        "normalize",
        "--input",
        source.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--session",
        "test-session",
        "--synthetic",
        "--format",
        "json",
    ];
    let result = success(&args);
    assert_eq!(result["events_written"], 4);
    let original = std::fs::read(&output).unwrap();
    assert_eq!(run(&args).status.code(), Some(2));
    assert_eq!(std::fs::read(&output).unwrap(), original);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    let timeline = success(&[
        "timeline",
        "--events",
        output.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(timeline["total_events"], 4);
    assert_eq!(timeline["coverage"]["synthetic_events"], 4);
    let payload = String::from_utf8(original).unwrap();
    assert!(!payload.contains("SECRET_TEST_VALUE"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let broken = directory.path().join("broken.json");
    std::fs::write(
        &broken,
        format!("{}\n{{", std::fs::read_to_string(source).unwrap()),
    )
    .unwrap();
    let partial = directory.path().join("partial.jsonl");
    assert_eq!(
        run(&[
            "normalize",
            "--input",
            broken.to_str().unwrap(),
            "--output",
            partial.to_str().unwrap(),
            "--session",
            "test-session"
        ])
        .status
        .code(),
        Some(2)
    );
    assert!(!partial.exists());
}

#[test]
fn doctor_discloses_live_collection_gaps_and_demo_is_synthetic() {
    let result = success(&["doctor", "--format", "json"]);
    assert!(result["native_probe"].is_null());
    for capability in result["capabilities"].as_array().unwrap() {
        if capability["name"].as_str().unwrap().ends_with(".monitor") {
            assert_eq!(capability["supported"], false);
        }
    }
    let result = success(&["demo", "--format", "json"]);
    assert_eq!(result["coverage"]["synthetic_events"], 3);
    assert_eq!(result["findings"][0]["status"], "candidate");
}

#[test]
fn budget_failures_produce_no_partial_report_or_database() {
    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("events.sqlite");
    let db = db.to_str().unwrap();
    for command in ["audit", "timeline"] {
        let result = run(&[
            command,
            "--events",
            &sample(),
            "--max-events",
            "2",
            "--format",
            "json",
        ]);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("limit exceeded"));
    }
    let result = run(&[
        "ingest",
        "--events",
        &sample(),
        "--db",
        db,
        "--max-bytes",
        "1",
    ]);
    assert_eq!(result.status.code(), Some(2));
    assert!(!Path::new(db).exists());
    success(&[
        "ingest",
        "--events",
        &sample(),
        "--db",
        db,
        "--format",
        "json",
    ]);
    let result = run(&["audit", "--db", db, "--max-events", "2", "--format", "json"]);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    let result = success(&["audit", "--db", db, "--max-events", "3", "--format", "json"]);
    assert_eq!(result["events_examined"], 3);
    assert_eq!(run(&["demo", "--max-events", "0"]).status.code(), Some(2));
}

#[test]
fn normalization_budget_failures_remove_temporary_output() {
    let directory = tempfile::tempdir().unwrap();
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/synthetic-eslogger.json");
    let output = directory.path().join("events.jsonl");
    let result = run(&[
        "normalize",
        "--input",
        source.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--session",
        "budget-test",
        "--max-events",
        "3",
    ]);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);

    // Normalization can expand a compact input: use a long capture ID to make
    // the output exceed a budget that still admits the whole input capture.
    let raw = serde_json::json!({"schema_version":1,"action_type":1,"global_seq_num":0,"time":"2026-11-12T10:00:00Z",
        "process":{"audit_token":{"pid":1,"pidversion":1},"executable":{"path":"/x"}},"event":{"open":{"file":{"path":"/f"}}}});
    let input = directory.path().join("raw.json");
    let bytes = serde_json::to_vec(&raw).unwrap();
    std::fs::write(&input, &bytes).unwrap();
    let result = run(&[
        "normalize",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--session",
        &"s".repeat(128),
        "--max-bytes",
        &bytes.len().to_string(),
    ]);
    assert_eq!(result.status.code(), Some(2));
    assert!(!output.exists());
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn scoped_database_pages_and_audits_apply_limits_after_sql_selection() {
    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("events.sqlite");
    let db = db.to_str().unwrap();
    success(&[
        "ingest",
        "--events",
        &sample(),
        "--db",
        db,
        "--format",
        "json",
    ]);
    let first = success(&[
        "timeline",
        "--db",
        db,
        "--limit",
        "1",
        "--max-events",
        "1",
        "--format",
        "json",
    ]);
    assert_eq!(first["total_events"], 3);
    assert_eq!(first["next_after"], "evt-01");
    let next = success(&[
        "timeline",
        "--db",
        db,
        "--limit",
        "1",
        "--max-events",
        "1",
        "--after",
        "evt-01",
        "--format",
        "json",
    ]);
    assert_eq!(next["events"][0]["event_id"], "evt-02");
    assert_eq!(next["next_after"], "evt-02");
    let range = success(&[
        "audit",
        "--db",
        db,
        "--since",
        "2026-11-12T10:00:00Z",
        "--until",
        "2026-11-12T10:00:01Z",
        "--max-events",
        "1",
        "--format",
        "json",
    ]);
    assert_eq!(range["events_examined"], 1);
    assert_eq!(range["policy"]["scope"]["until"], "2026-11-12T10:00:01Z");
    assert_eq!(
        run(&["audit", "--db", db, "--since", "2026-11-12T10:00:00"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(&["timeline", "--db", db, "--after", "evt-01"])
            .status
            .code(),
        Some(2)
    );
    let missing = directory.path().join("missing.sqlite");
    assert_eq!(
        run(&["migrate", "--db", missing.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    assert!(!missing.exists());
    assert_eq!(
        success(&["migrate", "--db", db, "--format", "json"])["database_schema_version"],
        2
    );
}

#[test]
fn file_and_database_pagination_agree_for_the_same_scope() {
    let directory = tempfile::tempdir().unwrap();
    let db = directory.path().join("events.sqlite");
    let db = db.to_str().unwrap();
    success(&[
        "ingest",
        "--events",
        &sample(),
        "--db",
        db,
        "--format",
        "json",
    ]);
    for after in ["evt-01", "evt-02"] {
        let file = success(&[
            "timeline",
            "--events",
            &sample(),
            "--limit",
            "1",
            "--after",
            after,
            "--format",
            "json",
        ]);
        let stored = success(&[
            "timeline", "--db", db, "--limit", "1", "--after", after, "--format", "json",
        ]);
        assert_eq!(file, stored);
    }
}

#[test]
fn app_time_and_page_filters_preserve_known_gaps_from_other_processes_in_the_capture() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("gaps.jsonl");
    let db = directory.path().join("history.sqlite");
    let mut events: Vec<Value> = std::fs::read_to_string(sample())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    events[2]["source"]["sequence"] = 10.into();
    events[2]["attributes"]["source_sequence_gap"] = 7.into();
    let mut unrelated = events[0].clone();
    unrelated["event_id"] = "unrelated-event".into();
    unrelated["application_id"] = "unrelated.app".into();
    unrelated["source"]["session_id"] = "unrelated-capture".into();
    unrelated["attributes"]["source_sequence_gap"] = 90.into();
    events.push(unrelated);
    std::fs::write(
        &input,
        events
            .iter()
            .map(|event| format!("{event}\n"))
            .collect::<String>(),
    )
    .unwrap();
    success(&[
        "ingest",
        "--events",
        input.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--format",
        "json",
    ]);
    for (source, path) in [("--events", &input), ("--db", &db)] {
        let report = success(&[
            "audit",
            source,
            path.to_str().unwrap(),
            "--app",
            "com.example.editor",
            "--format",
            "json",
        ]);
        assert_eq!(report["events_examined"], 2);
        assert_eq!(report["coverage"]["observed_sequence_gaps"], 7);
        assert_eq!(
            report["coverage"]["capture_context"][0]["events_observed"],
            3
        );
        assert_eq!(
            report["coverage"]["capture_context"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(report["coverage"]["total_dropped_events"].is_null());
        let page = success(&[
            "timeline",
            source,
            path.to_str().unwrap(),
            "--app",
            "com.example.editor",
            "--until",
            "2026-11-12T10:00:01Z",
            "--limit",
            "1",
            "--format",
            "json",
        ]);
        assert_eq!(page["events"].as_array().unwrap().len(), 1);
        assert_eq!(page["coverage"]["observed_sequence_gaps"], 7);
        assert_eq!(page["coverage"]["capture_context"][0]["events_observed"], 3);
        let empty = success(&[
            "audit",
            source,
            path.to_str().unwrap(),
            "--app",
            "missing.app",
            "--format",
            "json",
        ]);
        assert_eq!(empty["events_examined"], 0);
        assert!(empty["coverage"]["capture_context"]
            .as_array()
            .unwrap()
            .is_empty());
    }
}

#[test]
fn doctor_native_probe_distinguishes_a_checked_environment_from_compiled_support() {
    let result = success(&["doctor", "--probe", "--format", "json"]);
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    {
        assert_eq!(result["native_probe"]["status"], "available");
        assert_eq!(result["native_permissions"], "available");
        assert!(
            result["native_probe"]["observations_checked"]
                .as_u64()
                .unwrap()
                > 1
        );
        assert!(result["native_probe"]["detail"]
            .as_str()
            .unwrap()
            .contains("Target-specific"));
    }
    #[cfg(not(all(
        target_os = "linux",
        target_arch = "x86_64",
        any(target_env = "gnu", target_env = "musl")
    )))]
    {
        assert_eq!(result["native_probe"]["status"], "unsupported");
        assert_eq!(result["native_permissions"], "unsupported");
    }
}

#[test]
fn evidence_controls_are_visible_in_text_but_unchanged_in_json() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("controls.jsonl");
    let mut events: Vec<Value> = std::fs::read_to_string(sample())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let raw = "untrusted\u{1b}[31m\nINJECTED-LINE\t\u{202e}\\u{202e}";
    events[0]["resource"] = raw.into();
    events[0]["event_id"] = raw.into();
    events[0]["application_id"] = raw.into();
    events[1]["application_id"] = raw.into();
    std::fs::write(
        &input,
        events
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    for action in ["audit", "timeline"] {
        let result = run(&[action, "--events", input.to_str().unwrap()]);
        assert!(result.status.success());
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(!text.contains(['\u{1b}', '\u{202e}', '\t']));
        assert!(!text.lines().any(|line| line.starts_with("INJECTED-LINE")));
        assert!(text.contains("\\u{1b}[31m\\u{a}INJECTED-LINE\\u{9}\\u{202e}\\\\u{202e}"));
    }
    let timeline = success(&[
        "timeline",
        "--events",
        input.to_str().unwrap(),
        "--limit",
        "1",
        "--format",
        "json",
    ]);
    assert_eq!(timeline["events"][0]["resource"], raw);
    assert_eq!(timeline["next_after"], raw);
    let result = run(&[
        "timeline",
        "--events",
        input.to_str().unwrap(),
        "--limit",
        "1",
    ]);
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("exact next_after cursor"));
    let result = run(&[
        "timeline",
        "--events",
        input.to_str().unwrap(),
        "--after",
        "missing\u{1b}\u{202e}",
    ]);
    assert_eq!(result.status.code(), Some(2));
    assert!(!String::from_utf8(result.stderr)
        .unwrap()
        .contains(['\u{1b}', '\u{202e}']));
}

#[cfg(unix)]
#[test]
fn a_copied_pagination_argument_cannot_execute_cursor_text() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("must-not-exist");
    let input = directory.path().join("shell-cursor.jsonl");
    let cursor = format!(
        "event'$(touch {})`touch {}`\\\"; *",
        marker.display(),
        marker.display()
    );
    let mut events: Vec<Value> = std::fs::read_to_string(sample())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    events[0]["event_id"] = cursor.clone().into();
    std::fs::write(
        &input,
        events
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    let result = run(&[
        "timeline",
        "--events",
        input.to_str().unwrap(),
        "--limit",
        "1",
    ]);
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    let argument = text
        .lines()
        .find_map(|line| line.strip_prefix("More events: repeat the same scope with --after "))
        .unwrap();
    let copied = Command::new("/bin/sh")
        .args(["-c", &format!("printf '%s' {argument}")])
        .output()
        .unwrap();
    assert!(copied.status.success());
    assert_eq!(String::from_utf8(copied.stdout).unwrap(), cursor);
    assert!(!marker.exists());
}

#[cfg(unix)]
#[test]
fn a_closed_stdout_pipe_ends_cleanly_without_hiding_input_errors() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

    for args in [vec!["demo"], vec!["demo", "--format", "json"]] {
        let (reader, writer) = UnixStream::pair().unwrap();
        drop(reader);
        let output = Command::new(env!("CARGO_BIN_EXE_flowveil"))
            .args(args)
            .stdout(Stdio::from(OwnedFd::from(writer)))
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
    }
    let directory = tempfile::tempdir().unwrap();
    let (reader, writer) = UnixStream::pair().unwrap();
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_flowveil"))
        .args(["audit", "--events"])
        .arg(directory.path().join("missing.jsonl"))
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!output.stderr.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn other_stdout_failures_are_reported_without_panicking() {
    for args in [vec!["demo"], vec!["demo", "--format", "json"]] {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_flowveil"))
            .args(args)
            .stdout(full)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.starts_with("flowveil: "));
        assert!(!error.contains("panicked"));
    }
}

#[test]
fn directory_inventory_has_entry_and_metadata_limits_before_printing() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("Example.desktop"), "Exec=never-run-this").unwrap();
    std::fs::write(root.path().join("unmatched"), "not read").unwrap();
    for (flag, limit) in [
        ("--max-entries", "0"),
        ("--max-entries", "2"),
        ("--max-bytes", "1"),
    ] {
        let output = run(&[
            "scan",
            "--root",
            root.path().to_str().unwrap(),
            flag,
            limit,
            "--format",
            "json",
        ]);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr)
            .unwrap()
            .contains("inventory"));
    }
    let result = success(&[
        "scan",
        "--root",
        root.path().to_str().unwrap(),
        "--max-entries",
        "3",
        "--format",
        "json",
    ]);
    assert_eq!(result["applications"].as_array().unwrap().len(), 1);
    assert_eq!(result["entries_examined"], 3);
    assert_eq!(result["limits"]["max_entries"], 3);
}

#[test]
fn normalize_omits_only_allowlisted_files_before_publication() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("allowlist.json");
    let input = dir.path().join("events.json");
    let output = dir.path().join("out.jsonl");
    let args = [
        "normalize",
        "--input",
        input.to_str().unwrap(),
        "--session",
        "policy",
        "--synthetic",
        "--output",
        output.to_str().unwrap(),
        "--allowlist",
        rules.to_str().unwrap(),
        "--format",
        "json",
    ];
    let sample = include_str!("../../../samples/synthetic-eslogger.json");
    let path = "/Users/example/.ssh/id_ed25519";
    std::fs::write(&input, sample).unwrap();
    std::fs::write(&rules, r#"{"files":["/Users/example/.ssh/id_ed25519"]}"#).unwrap();
    let status = success(&args);
    assert_eq!(status["excluded_file_events"], 1);
    let kept = std::fs::read_to_string(&output).unwrap();
    assert!(!kept.contains(path));
    assert!(kept.contains("process.exec"));
    assert!(kept.contains("process.exit"));
    assert!(std::fs::read_to_string(&input).unwrap().contains(path));
    std::fs::remove_file(&output).unwrap();
    std::fs::write(&input, sample.replace(path, &format!("{path}.backup"))).unwrap();
    assert_eq!(success(&args)["excluded_file_events"], 0);
    assert!(std::fs::read_to_string(&output)
        .unwrap()
        .contains(".backup"));
}

#[test]
fn invalid_allowlist_never_publishes_output() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("allowlist.json");
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/synthetic-eslogger.json");
    let output = dir.path().join("out.jsonl");
    for invalid in [
        r#"{"files":["relative"]}"#,
        r#"{"files":["/"]}"#,
        r#"{"files":["/tmp/../private"]}"#,
        r#"{"filess":[]}"#,
    ] {
        std::fs::write(&rules, invalid).unwrap();
        let result = run(&[
            "normalize",
            "--input",
            input.to_str().unwrap(),
            "--session",
            "policy",
            "--output",
            output.to_str().unwrap(),
            "--allowlist",
            rules.to_str().unwrap(),
        ]);
        assert_eq!(result.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&result.stderr).contains("allowlist"));
        assert!(!output.exists());
    }
}

#[test]
fn agent_allowlist_scopes_patterns_to_the_given_executable() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules.json");
    let input = dir.path().join("log.json");
    let out = dir.path().join("out.jsonl");
    std::fs::write(
        &rules,
        include_str!("../../../samples/agent-allowlist.json"),
    )
    .unwrap();
    let mut lines = Vec::new();
    for (i, (exe, path)) in [
        ("codex", ".codex/state_5.sqlite"),
        ("codex", ".codex/goals_1.sqlite-shm"),
        ("codex", ".codex/sessions/2026/12/16/rollout-abc.jsonl"),
        ("codex", ".codex/app-server-daemon/daemon.stderr.log"),
        ("codex", ".codex/thread-writer-locks/abc.lock"),
        ("codex", ".codex/tmp/arg0-macos/codex-arg0abc/.lock"),
        ("codex", ".codex/auth.json"),
        ("codex", ".codex/state_5.sqlite.bak"),
        ("codex", ".codex/sessions/2026/12/16/private.jsonl"),
        ("codex", ".ssh/config"),
        ("codex", "project/.env"),
        ("helper", ".codex/state_5.sqlite"),
        ("claude", ".claude/projects/example/trace.jsonl"),
        ("codex", ".claude/projects/example/trace.jsonl"),
        ("claude", ".claude/projects/example/extra/trace.jsonl"),
    ]
    .into_iter()
    .enumerate()
    {
        lines.push(serde_json::json!({"schema_version":1,"action_type":1,"global_seq_num":i,"time":"2026-11-12T10:00:00Z",
            "process":{"audit_token":{"pid":100+i,"pidversion":2,"euid":501},"executable":{"path":format!("/bin/{exe}")}},
            "event":{"open":{"fflag":1,"file":{"path":format!("/Users/example/{path}")}}}}).to_string());
    }
    std::fs::write(&input, lines.join("\n")).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_flowveil"))
        .env("HOME", "/Users/example")
        .args([
            "normalize",
            "--input",
            input.to_str().unwrap(),
            "--session",
            "example",
            "--synthetic",
            "--allowlist",
            rules.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let status: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(status["excluded_file_events"], 7);
    let kept = std::fs::read_to_string(out).unwrap();
    assert_eq!(kept.lines().count(), 8);
    for path in [
        "auth.json",
        "state_5.sqlite.bak",
        "private.jsonl",
        ".ssh/config",
        "project/.env",
        "/bin/helper",
    ] {
        assert!(kept.contains(path));
    }
    assert!(!kept.contains("rollout-abc"));
}
