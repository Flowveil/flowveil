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

#[test]
fn background_monitor_tracks_restarts_and_obeys_controls() {
    use std::time::{Duration, Instant};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let dir = root.join("live");
    // A dedicated copy of this test executable runs only the fixture below.
    let agent = root.join("fixture  agent");
    std::fs::copy(std::env::current_exe().unwrap(), &agent).unwrap();
    let skip = root.join("excluded.txt");
    let keep = root.join("visible.txt");
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let baseline = root.join("baseline.sqlite");
    let rules = root.join("rules.json");
    std::fs::write(&rules, serde_json::json!({"files":[skip]}).to_string()).unwrap();
    let control = |action: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_flowveil"));
        cmd.args(["monitor", action, "--output"]).arg(&dir);
        if action == "start" {
            cmd.arg("--executable")
                .arg(&agent)
                .arg("--workspace")
                .arg(&workspace)
                .arg("--baseline")
                .arg(&baseline)
                .arg("--sensitive-path")
                .arg(&keep)
                .arg("--sensitive-path")
                .arg(&skip)
                .arg("--allowlist")
                .arg(&rules);
        }
        cmd.output().unwrap()
    };
    let ok = |action: &str| {
        let out = control(action);
        assert!(
            out.status.success(),
            "{action}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let wait_for = |needle: &str| {
        let end = Instant::now() + Duration::from_secs(15);
        loop {
            let html = std::fs::read_to_string(dir.join("index.html")).unwrap();
            assert!(!html.contains("excluded.txt"));
            if html.contains(needle) {
                return;
            }
            assert!(Instant::now() < end, "missing {needle}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let mut stopped = false;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ok("start");
        assert!(ok("status").contains("Waiting"));
        assert!(!control("start").status.success());
        for attempt in 0..2 {
            let mut child = Command::new(&agent)
                .args(["--exact", "monitor_fixture"])
                .env("FLOWVEIL_TEST_FILES", &root)
                .spawn()
                .unwrap();
            wait_for(&format!(r#""{}":["fixture  agent""#, child.id()));
            wait_for("visible.txt");
            wait_for(r#""persistent":true,"outside":[0"#);
            wait_for(r#""unavailable":false"#);
            wait_for(r#""hint":"Configured sensitive path""#);
            let bytes = std::fs::read(&baseline).unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains("visible.txt"));
            if attempt == 0 {
                ok("pause");
                assert!(ok("status").contains("Paused"));
                child.kill().unwrap();
                child.wait().unwrap();
                ok("resume");
                wait_for(r#""state":"Waiting""#);
            } else {
                // Let the same fixture establish a loopback connection only
                // after we have seen its open file in a previous sample.
                std::fs::write(root.join("connect"), []).unwrap();
                wait_for(r#""linked":1"#);
                wait_for("127.0.0.1:");
                ok("stop");
                stopped = true;
                assert!(child.try_wait().unwrap().is_none());
                child.kill().unwrap();
                child.wait().unwrap();
            }
        }
        assert!(keep.exists());
        wait_for(r#""state":"Stopped""#);
        assert!(!control("status").status.success());
    }));
    if !stopped && dir.exists() {
        control("stop");
    }
    if let Err(err) = result {
        std::panic::resume_unwind(err);
    }
}

#[test]
fn monitor_fixture() {
    let Some(root) = std::env::var_os("FLOWVEIL_TEST_FILES") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let _keep = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join("visible.txt"))
        .unwrap();
    let _skip = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join("excluded.txt"))
        .unwrap();
    let mut sockets = None;
    for _ in 0..350 {
        if sockets.is_none() && root.join("connect").exists() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            sockets = Some((client, listener.accept().unwrap().0));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
