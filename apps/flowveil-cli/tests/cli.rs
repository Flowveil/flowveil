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
    for capability in result["capabilities"].as_array().unwrap() {
        if capability["name"].as_str().unwrap().ends_with(".monitor") {
            assert_eq!(capability["supported"], false);
        }
    }
    let result = success(&["demo", "--format", "json"]);
    assert_eq!(result["coverage"]["synthetic_events"], 3);
    assert_eq!(result["findings"][0]["status"], "candidate");
}
