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
    let launcher = root.join("agent-link");
    std::os::unix::fs::symlink(&agent, &launcher).unwrap();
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
        if action == "task-start" {
            cmd.arg("--workspace").arg(&workspace);
        }
        if action == "start" {
            cmd.arg("--executable")
                .arg(&agent)
                .arg("--workspace")
                .arg(&workspace)
                .arg("--audit-workspace")
                .arg("--baseline")
                .arg(&baseline)
                .arg("--daily-store")
                .arg(root.join("daily.json"))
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
        let status = || {
            let output = Command::new(env!("CARGO_BIN_EXE_flowveil"))
                .args(["monitor", "status", "--json", "--output"])
                .arg(&dir)
                .output()
                .unwrap();
            assert!(output.status.success());
            assert!(!String::from_utf8_lossy(&output.stdout).contains("fixture"));
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
        };
        let idle = status();
        assert_eq!(idle["state"], "Waiting");
        assert_eq!(idle["targets"], 1);
        assert_eq!(idle["active"], 0);
        assert_eq!(idle["notices"], 0);
        assert_eq!(idle["high_recent"], 0);
        assert_eq!(idle["unread"], 0);
        assert!(ok("status").contains("Waiting"));
        assert!(!control("start").status.success());
        ok("task-start");
        let started = status()["task"]["started"].as_i64().unwrap();
        assert!(!control("task-start").status.success());
        for attempt in 0..2 {
            let mut child = Command::new(if attempt == 0 { &launcher } else { &agent })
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
                let active = status();
                assert_eq!(active["active"], 1);
                assert_eq!(active["high_recent"], 1);
                assert_eq!(active["unread_high"], 1);
                ok("mark-all-read");
                assert_eq!(status()["unread"], 0);
                assert_eq!(status()["high_recent"], 1);
                ok("pause");
                assert_eq!(status()["state"], "Paused");
                assert!(!control("task-start").status.success());
                std::fs::write(workspace.join("paused.txt"), []).unwrap();
                assert!(ok("status").contains("Paused"));
                child.kill().unwrap();
                child.wait().unwrap();
                ok("resume");
                wait_for(r#""state":"Waiting""#);
            } else {
                // Let the same fixture establish a loopback connection only
                // after we have seen its open file in a previous sample.
                std::fs::write(workspace.join("in-project.txt"), b"private fixture content")
                    .unwrap();
                std::fs::write(root.join("connect"), []).unwrap();
                wait_for(r#""linked":1"#);
                wait_for("127.0.0.1:");
                wait_for("in-project.txt");
                wait_for(r#""listener":{"pid":"#);
                ok("task-end");
                assert!(!control("task-end").status.success());
                assert_eq!(status()["task"]["running"], false);
                let task =
                    std::fs::read_to_string(dir.join(format!("task-{started}.html"))).unwrap();
                assert!(task.contains("visible.txt") && task.contains(r#""gaps":true"#));
                assert!(
                    !task.contains("excluded.txt") && !task.contains("private fixture content")
                );
                assert!(!task.contains("127.0.0.1:"));
                ok("stop");
                stopped = true;
                assert!(child.try_wait().unwrap().is_none());
                child.kill().unwrap();
                child.wait().unwrap();
            }
        }
        let html = std::fs::read_to_string(dir.join("index.html")).unwrap();
        let raw = html
            .split_once(r#"<script id="evidence-data" type="application/json">"#)
            .unwrap()
            .1
            .split_once("</script>")
            .unwrap()
            .0;
        let snapshot: serde_json::Value = serde_json::from_str(raw).unwrap();
        let alerts = &snapshot["review"]["alerts"];
        assert_eq!(alerts["notifications"]["enabled"], false);
        assert_eq!(alerts["notifications"]["submitted"], 0);
        let items = alerts["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["kind"], "sensitive");
        assert_eq!(items[0]["high"], true);
        assert_eq!(items[0]["samples"][0], keep.to_str().unwrap());
        let replay = snapshot["review"]["replay"]["events"].as_array().unwrap();
        assert!(replay
            .iter()
            .any(|e| e["hint"] == "Configured sensitive path"));
        assert!(replay.iter().any(|e| e["kind"] == "peer"));
        assert!(!raw.contains("excluded.txt"));
        assert!(!raw.contains("private fixture content") && !raw.contains("paused.txt"));
        assert_eq!(snapshot["changes"]["counts"], serde_json::json!([1, 0, 0]));
        assert_eq!(
            snapshot["changes"]["events"][0]["open"],
            serde_json::json!([])
        );
        let report = std::fs::read_to_string(dir.join("daily.html")).unwrap();
        let data = report
            .split_once(r#"<script id="evidence-data" type="application/json">"#)
            .unwrap()
            .1
            .split_once("</script>")
            .unwrap()
            .0;
        assert!(
            !data.contains("visible.txt") && !data.contains("127.0.0.1") && !data.contains("nonce")
        );
        let digest: serde_json::Value = serde_json::from_str(data).unwrap();
        assert_eq!(digest["persistent"], true);
        assert_eq!(digest["save_failed"], false);
        let days = digest["days"].as_object().unwrap();
        assert!(days.values().any(|day| day["linked"].as_u64().unwrap() > 0));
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
            sockets = Some((client, listener.accept().unwrap().0, listener));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[test]
fn follows_a_release_rollover_while_both_versions_are_running() {
    use std::os::unix::fs::symlink;
    use std::time::{Duration, Instant};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let link = root.join("current");
    let output = root.join("live");
    let control = |action: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_flowveil"));
        cmd.args(["monitor", action, "--output"]).arg(&output);
        if action == "start" {
            cmd.args(["--follow-releases", "--executable"])
                .arg(link.join("bin/agent"));
        }
        cmd.output().unwrap().status.success()
    };
    let launch = |version: &str| {
        let dir = root.join("releases").join(version);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let exe = dir.join("bin/agent");
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        symlink(&dir, root.join("pending")).unwrap();
        std::fs::rename(root.join("pending"), &link).unwrap();
        Command::new(exe)
            .args(["--exact", "monitor_fixture"])
            .env("FLOWVEIL_TEST_FILES", &root)
            .spawn()
            .unwrap()
    };
    let wait = |version: &str, expected: &[u32]| {
        let end = Instant::now() + Duration::from_secs(15);
        loop {
            let html = std::fs::read_to_string(output.join("index.html")).unwrap();
            let raw = html
                .split_once(r#"<script id="evidence-data" type="application/json">"#)
                .unwrap()
                .1
                .split_once("</script>")
                .unwrap()
                .0;
            let d: serde_json::Value = serde_json::from_str(raw).unwrap();
            let observed = d["processes"].as_object().unwrap();
            if d["targets"][0]["version"] == version
                && observed.len() == expected.len()
                && expected
                    .iter()
                    .all(|pid| observed.contains_key(&pid.to_string()))
            {
                assert_eq!(d["targets"].as_array().unwrap().len(), 1);
                assert_eq!(d["targets"][0]["active"], true);
                break;
            }
            assert!(Instant::now() < end, "release {version} did not match");
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    let mut old = launch("v1");
    let mut new = None;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert!(control("start"));
        wait("v1", &[old.id()]);
        let replacement = new.insert(launch("v2"));
        wait("v2", &[old.id(), replacement.id()]);
        old.kill().unwrap();
        old.wait().unwrap();
        wait("v2", &[replacement.id()]);
    }));
    if output.exists() {
        control("stop");
    }
    for mut child in [Some(old), new].into_iter().flatten() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if let Err(err) = result {
        std::panic::resume_unwind(err);
    }
}

#[test]
fn prompt_hooks_are_opt_in_private_and_isolated() {
    use std::io::Write;
    use std::process::Stdio;
    // A short directory also allows a direct Unix socket connection below.
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let dir = temp.path().join("monitor #1");
    let run = |action: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_flowveil"));
        cmd.args(["monitor", action, "--output"]).arg(&dir);
        cmd
    };
    let hook = |agent: &str, event: serde_json::Value| {
        let mut child = run("hook")
            .args(["--agent", agent])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(event.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success() && out.stdout.is_empty() && out.stderr.is_empty(),
            "hook must never interfere with the agent"
        );
    };
    let read = || {
        let html = std::fs::read_to_string(dir.join("index.html")).unwrap();
        assert!(!html.contains("SECRET_MARKER") && !html.contains("private-session"));
        let raw = html
            .split_once(r#"<script id="evidence-data" type="application/json">"#)
            .unwrap()
            .1
            .split_once("</script>")
            .unwrap()
            .0;
        serde_json::from_str::<serde_json::Value>(raw).unwrap()["review"]["prompts"].clone()
    };
    let set = |mode: &str| assert!(run("prompts").arg(mode).output().unwrap().status.success());
    let start = serde_json::json!({"hook_event_name":"UserPromptSubmit","session_id":"private-session","turn_id":"A","prompt":"Review <test> today","transcript_path":"SECRET_MARKER"});
    assert!(run("start")
        .args(["--executable", "/usr/bin/true"])
        .output()
        .unwrap()
        .status
        .success());
    let test = std::panic::catch_unwind(|| {
        // A hook may give up before the monitor accepts its connection.
        // macOS can then reject SO_RCVTIMEO on this disconnected stream.
        for _ in 0..3 {
            drop(std::os::unix::net::UnixStream::connect(dir.join(".control")).unwrap());
        }
        assert!(run("status")
            .arg("--json")
            .output()
            .unwrap()
            .status
            .success());
        hook("codex", start.clone());
        assert_eq!(read()["mode"], "off");
        set("metadata");
        hook("codex", start.clone());
        set("metadata");
        assert_eq!(read()["turns"].as_array().unwrap().len(), 1);
        assert_eq!(read()["turns"][0]["preview"], serde_json::Value::Null);
        assert!(!read().to_string().contains("Review"));
        set("preview");
        hook("codex", start.clone());
        let tool = serde_json::json!({"hook_event_name":"PreToolUse","session_id":"private-session","turn_id":"A","tool_use_id":"test","tool_name":"Bash","tool_input":{"command":"SECRET_MARKER"}});
        hook("codex", tool.clone());
        hook("codex", tool);
        hook(
            "claude",
            serde_json::json!({"hook_event_name":"UserPromptSubmit","session_id":"private-session","prompt_id":"A","prompt":"password=SECRET_MARKER"}),
        );
        hook(
            "codex",
            serde_json::json!({"hook_event_name":"Stop","session_id":"private-session","turn_id":"A","last_assistant_message":"SECRET_MARKER"}),
        );
        run("pause").output().unwrap();
        hook(
            "codex",
            serde_json::json!({"hook_event_name":"UserPromptSubmit","session_id":"private-session","turn_id":"B","prompt":"SECRET_MARKER"}),
        );
        run("resume").output().unwrap();
        let prompts = read();
        let turns = prompts["turns"].as_array().unwrap();
        assert_eq!(turns.len(), 2);
        let codex = turns.iter().find(|t| t["agent"] == "codex").unwrap();
        assert_eq!(codex["preview"], "Review <test> today");
        assert!(codex["ended"].is_number());
        assert_eq!(codex["tools"].as_array().unwrap().len(), 1);
        assert_eq!(codex["tools"][0]["name"], "Bash");
        assert!(turns.iter().any(|t| t["redacted"] == true));
        let compact = run("status").arg("--json").output().unwrap();
        assert!(!String::from_utf8_lossy(&compact.stdout).contains("Review"));
        set("off");
        assert_eq!(read()["turns"], serde_json::json!([]));
    });
    run("stop").output().unwrap();
    hook("codex", start);
    test.unwrap();
}

#[test]
fn managed_monitor_carries_only_unread_summaries_across_restarts() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let dir = root.join("test live");
    let agent = root.join("fixture");
    std::fs::copy(std::env::current_exe().unwrap(), &agent).unwrap();
    let run = |cmd: &str| {
        let mut process = Command::new(env!("CARGO_BIN_EXE_flowveil"));
        process.args(["monitor", cmd, "--output"]).arg(&dir);
        match cmd {
            "start" => {
                process
                    .args(["--archive-previous", "--executable"])
                    .arg(&agent);
            }
            "status" => {
                process.arg("--json");
            }
            _ => {}
        }
        let result = process.output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        result.stdout
    };
    let sample = |mark: bool| {
        run("start");
        if mark {
            run("mark-all-read");
        }
        let status = run("status");
        run("stop");
        serde_json::from_slice::<serde_json::Value>(&status).unwrap()
    };
    assert_eq!(sample(false)["unread"], 0);
    // Simulate a private managed snapshot from before the inbox existed.
    let index = dir.join("index.html");
    let previous = serde_json::json!({"review": {
        "prompts":{"turns":[{"preview":"old private request"}]},
        "alerts":{"items":[
          {"id":4,"kind":"sensitive","last":400,"name":"agent","high":true,"read":false,"expected":false,"samples":["old private path"]},
          {"id":3,"kind":"peer","last":300,"name":"agent","high":false,"read":true,"expected":false},
          {"id":2,"kind":"repeat","last":200,"name":"agent","high":false,"read":false,"expected":true},
          {"id":1,"kind":"outside","last":100,"name":"agent","high":false,"read":false,"expected":false}
        ]}
    }});
    let marker = r#"<script id="evidence-data" type="application/json">"#;
    std::fs::write(
        &index,
        format!("{marker}{previous}</script>\n</body></html>\n"),
    )
    .unwrap();
    let restored = sample(false);
    assert_eq!(restored["unread"], 2);
    assert_eq!(restored["unread_high"], 1);
    assert_eq!(restored["high_recent"], 0);
    let html = std::fs::read_to_string(&index).unwrap();
    assert!(!html.contains("old private"));
    let frame: serde_json::Value = serde_json::from_str(
        html.split_once(marker)
            .unwrap()
            .1
            .split_once("</script>")
            .unwrap()
            .0,
    )
    .unwrap();
    let center = &frame["review"]["alerts"];
    assert_eq!(center["total"], 0);
    assert_eq!(center["inbox"][0]["finding"], 4);
    assert_eq!(center["inbox"][0]["id"], "a1");
    let source = center["inbox"][0]["archive"].as_str().unwrap();
    assert!(root.join(source).join("index.html").is_file());
    assert_eq!(sample(false)["unread"], 2);
    assert_eq!(sample(true)["unread"], 0);
    assert_eq!(sample(false)["unread"], 0);
}
