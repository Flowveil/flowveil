// Licensed under the Apache License, Version 2.0.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_flowveil"))
        .args(args)
        .output()
        .unwrap()
}

fn sample() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/synthetic-events.jsonl")
}

fn embedded_data(html: &str) -> Value {
    let start = html.find("<script id=\"evidence-data\"").unwrap();
    let start = start + html[start..].find('>').unwrap() + 1;
    let end = start + html[start..].find("</script>").unwrap();
    serde_json::from_str(&html[start..end]).unwrap()
}

#[test]
fn sensitive_reads_are_visible_independently_of_network_candidates() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("pilot.html");
    let input = sample().with_file_name("synthetic-agent-audit.jsonl");
    let options = [
        "--events",
        input.to_str().unwrap(),
        "--sensitive-path",
        "/synthetic/private",
    ];
    let audit = run(&[&["audit", "--format", "json"][..], &options].concat());
    assert!(audit.status.success());
    let data: Value = serde_json::from_slice(&audit.stdout).unwrap();
    assert_eq!(data["findings"].as_array().unwrap().len(), 1);
    assert_eq!(
        data["findings"][0]["evidence_event_ids"],
        json!(["same-1", "same-2"])
    );
    let reads = data["sensitive_reads"].as_array().expect("sensitive reads");
    assert_eq!(
        reads
            .iter()
            .map(|read| read["event_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["read-only-1", "split-2", "same-1"]
    );
    assert_eq!(reads[1]["application_id"], "/synthetic/helper");
    assert_eq!(reads[1]["process_instance_id"], "split-helper");
    assert_eq!(reads[1]["session_id"], "split");
    assert_eq!(reads[1]["resource"], "/synthetic/private/dummy.txt");
    assert_eq!(reads[1]["bytes_read"], 64);
    assert_eq!(reads[1]["sensitivity_basis"], "configured_path");

    let result = run(&[
        &[
            "report",
            "--format",
            "json",
            "--output",
            output.to_str().unwrap(),
        ][..],
        &options,
    ]
    .concat());
    assert!(result.status.success());
    let status: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(status["sensitive_reads"], 3);
    let html = embedded_data(&std::fs::read_to_string(output).unwrap());
    assert_eq!(html["sensitive_reads"], data["sensitive_reads"]);

    let text = run(&[&["audit", "--session", "read-only"][..], &options].concat());
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    for label in [
        "1 event, 1 sensitive read, 0 candidate findings",
        "read-only-1",
        "64 bytes",
        "/synthetic/private/dummy.txt",
        "read-only-agent",
    ] {
        assert!(text.contains(label), "{text}");
    }
    assert!(!text.contains("split-helper"));
}

#[test]
fn sensitive_reads_require_success_and_positive_bytes_on_an_eligible_read() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("reads.jsonl");
    let base: Value = serde_json::from_str(
        std::fs::read_to_string(sample())
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let mut lines = Vec::new();
    for (i, (operation, outcome, bytes, truncated)) in [
        ("open", "success", Some(1), false),
        ("read", "failure", Some(1), false),
        ("read", "attempt", Some(1), false),
        ("read", "unknown", Some(1), false),
        ("read", "success", None, false),
        ("read", "success", Some(0), false),
        ("read", "success", Some(1), true),
        ("read", "success", Some(u64::MAX), false),
    ]
    .into_iter()
    .enumerate()
    {
        let mut event = base.clone();
        event["event_id"] = json!(format!("event-{i}"));
        event["source"]["sequence"] = json!(i + 1);
        event["attributes"]["operation"] = json!(operation);
        event["attributes"]["path_truncated"] = json!(truncated);
        event["outcome"] = json!(outcome);
        if let Some(bytes) = bytes {
            event["attributes"]["bytes_read"] = json!(bytes);
        }
        lines.push(event.to_string());
    }
    std::fs::write(&input, lines.join("\n")).unwrap();
    let result = run(&[
        "audit",
        "--events",
        input.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let data: Value = serde_json::from_slice(&result.stdout).unwrap();
    let reads = data["sensitive_reads"].as_array().expect("sensitive reads");
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0]["bytes_read"], u64::MAX);
    assert_eq!(reads[0]["sensitivity_basis"], "imported_event_attribute");
    assert_eq!(data["findings"], json!([]));
}

#[test]
fn exported_evidence_matches_audit_and_preserves_filtered_capture_context() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("report.html");
    let result = run(&[
        "report",
        "--events",
        sample().to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let status: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(status["events_examined"], 3);
    assert_eq!(status["candidate_findings"], 1);
    assert_eq!(
        status["bytes_written"],
        std::fs::metadata(&output).unwrap().len()
    );
    let data = embedded_data(&std::fs::read_to_string(&output).unwrap());
    let audit = run(&[
        "audit",
        "--events",
        sample().to_str().unwrap(),
        "--format",
        "json",
    ]);
    let audit: Value = serde_json::from_slice(&audit.stdout).unwrap();
    for field in ["coverage", "policy", "findings", "events_examined"] {
        assert_eq!(data[field], audit[field]);
    }
    for finding in data["findings"].as_array().unwrap() {
        for id in finding["evidence_event_ids"].as_array().unwrap() {
            assert!(data["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|event| event["event_id"] == *id));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let filtered = directory.path().join("filtered.html");
    let result = run(&[
        "report",
        "--events",
        sample().to_str().unwrap(),
        "--app",
        "com.example.editor",
        "--output",
        filtered.to_str().unwrap(),
    ]);
    assert!(result.status.success());
    let filtered = embedded_data(&std::fs::read_to_string(filtered).unwrap());
    assert_eq!(filtered["events_examined"], 2);
    assert_eq!(
        filtered["coverage"]["capture_context"][0]["events_observed"],
        3
    );
}

#[test]
fn untrusted_event_text_stays_json_data_and_large_integers_stay_exact() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("events.jsonl");
    let output = directory.path().join("report.html");
    let payload = "</script><script>globalThis.FLOWVEIL_INJECTED=true</script><img src=\"https://invalid.example/secret\">";
    let mut events: Vec<Value> = std::fs::read_to_string(sample())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    events[0]["resource"] = json!(format!("/tmp/{payload}"));
    events[0]["application_id"] = json!(payload);
    events[1]["application_id"] = json!(payload);
    events[1]["event_type"] = json!("network.transfer");
    events[1]["attributes"]["bytes_sent"] = json!(u64::MAX);
    events[2]["attributes"]["source_sequence_gap"] = json!(u64::MAX);
    std::fs::write(
        &input,
        events
            .iter()
            .map(|event| serde_json::to_string(event).unwrap())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    let result = run(&[
        "report",
        "--events",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let html = std::fs::read_to_string(output).unwrap();
    assert!(!html.contains(payload));
    assert!(html.contains("\\u003c/script\\u003e"));
    assert!(html.contains("connect-src 'none'"));
    let data = embedded_data(&html);
    assert_eq!(data["events"][0]["application_id"], payload);
    assert_eq!(data["events"][1]["attributes"]["bytes_sent"], u64::MAX);
    assert_eq!(data["coverage"]["observed_sequence_gaps"], u64::MAX);
}

#[test]
fn report_budget_failures_and_output_collisions_leave_no_temporary_file() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("report.html");
    for bound in ["0", "1", "2000"] {
        let result = run(&[
            "report",
            "--events",
            sample().to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--max-report-bytes",
            bound,
            "--format",
            "json",
        ]);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }
    std::fs::write(&output, "preserve original").unwrap();
    let result = run(&[
        "report",
        "--events",
        sample().to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(
        std::fs::read_to_string(&output).unwrap(),
        "preserve original"
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}
