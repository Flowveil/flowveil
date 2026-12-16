// Licensed under the Apache License, Version 2.0.
#![cfg(target_os = "macos")]

use std::process::Command;

#[test]
fn watches_an_arbitrary_owned_process_without_saving_allowlisted_paths() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let skip = root.join("excluded-fixture.txt");
    let keep = root.join("visible-fixture.txt");
    let rules = root.join("rules.json");
    let dest = root.join("snapshot");
    let _hidden = std::fs::File::create(&skip).unwrap();
    let _visible = std::fs::File::create(&keep).unwrap();
    std::fs::write(&rules, serde_json::json!({"files":[skip]}).to_string()).unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_flowveil"))
            .args([
                "watch",
                "--pid",
                &std::process::id().to_string(),
                "--duration",
                "1",
                "--output",
                dest.to_str().unwrap(),
                "--allowlist",
                rules.to_str().unwrap(),
            ])
            .output()
            .unwrap()
    };
    let result = run();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let html = std::fs::read_to_string(dest.join("index.html")).unwrap();
    assert!(html.contains("visible-fixture.txt"));
    assert!(!html.contains("excluded-fixture.txt"));
    assert!(html.contains("watch-"));
    let data: serde_json::Value = serde_json::from_str(
        html.split_once(r#"<script id="evidence-data" type="application/json">"#)
            .unwrap()
            .1
            .split_once("</script>")
            .unwrap()
            .0,
    )
    .unwrap();
    assert_eq!(
        data["series"][0]["files"],
        data["files"].as_array().unwrap().len()
    );
    assert_eq!(
        data["series"][0]["connections"],
        data["peers"].as_array().unwrap().len()
    );
    assert_eq!(
        data["series"][0]["processes"],
        data["processes"].as_object().unwrap().len()
    );
    assert!(!run().status.success());
}
