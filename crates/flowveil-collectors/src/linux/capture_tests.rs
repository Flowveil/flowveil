// Licensed under the Apache License, Version 2.0.

use super::*;
use crate::linux::CommandCollector;
use serde_json::Value;

fn capture(arguments: &[&str], duration: Duration) -> (Vec<SecurityEvent>, CaptureSummary) {
    let mut collector = CommandCollector::spawn(CommandCaptureOptions {
        command: arguments.iter().map(OsString::from).collect(),
        session_id: "test".into(),
        duration,
        max_tasks: 128,
        cancelled: Arc::new(AtomicBool::new(false)),
    })
    .unwrap();
    let mut events = Vec::new();
    while let Some(event) = collector.next_event().unwrap() {
        events.push(event);
    }
    flowveil_events::batch::validate_batch(&events).unwrap();
    let summary = serde_json::to_value(collector.summary()).unwrap();
    assert!(summary["finished_at"].is_string());
    let summary = collector.summary().clone();
    (events, summary)
}

#[test]
fn explicit_untraced_children_fail_before_creation() {
    let directory = tempfile::tempdir().unwrap();
    let binary = directory.path().join("untraced");
    let built = Command::new("cc")
        .args(["-O2", "-Wall", "-Wextra", "-Werror"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/untraced.c"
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
    for mode in ["clone", "clone3"] {
        let marker = directory.path().join(mode);
        let mut collector = CommandCollector::spawn(CommandCaptureOptions {
            command: vec![
                binary.as_os_str().into(),
                mode.into(),
                marker.as_os_str().into(),
            ],
            session_id: "untraced-test".into(),
            duration: Duration::from_secs(5),
            max_tasks: 1,
            cancelled: Arc::new(AtomicBool::new(false)),
        })
        .unwrap();
        let error = loop {
            match collector.next_event() {
                Ok(Some(_)) => continue,
                Ok(None) => panic!("untraced creation completed without an explicit failure"),
                Err(error) => break error,
            }
        };
        drop(collector);
        assert!(
            error.to_string().contains("CLONE_UNTRACED"),
            "{mode}: {error}"
        );
        assert!(!marker.exists(), "{mode} created an untraced child");
    }
}

#[test]
fn thread_descriptor_handles_preserve_private_tables_and_follow_leader_exit() {
    let supported = match system::open_task(std::process::id(), system::PIDFD_THREAD) {
        Ok(_) => true,
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => false,
        Err(error) => panic!("thread pidfd capability probe failed: {error}"),
    };
    eprintln!("thread descriptor handles available: {supported}");
    let directory = tempfile::tempdir().unwrap();
    let binary = directory.path().join("thread-fds");
    let built = Command::new("cc")
        .args(["-O2", "-pthread"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/thread_fds.c"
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
    let input = directory.path().join("input");
    let secret = "PRIVATE-THREAD-DATA-MUST-NOT-BE-COPIED";
    std::fs::write(&input, secret).unwrap();
    for mode in ["private-fds", "leader-exit"] {
        let (events, summary) = capture(
            &[binary.to_str().unwrap(), mode, input.to_str().unwrap()],
            Duration::from_secs(5),
        );
        assert_eq!(summary.stop_reason, StopReason::Exited);
        assert_eq!(
            summary.root_exit_code,
            Some(if mode == "leader-exit" { 7 } else { 0 })
        );
        assert_eq!(summary.tasks_observed, 2);
        assert!(events
            .iter()
            .all(|event| event.process_instance_id == events[0].process_instance_id));
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event_type == EventType::ProcessExit)
                .count(),
            1
        );
        assert!(!serde_json::to_string(&events).unwrap().contains(secret));
        let observed: Vec<_> = events
            .iter()
            .filter(|event| event.resource == input.to_str().unwrap())
            .collect();
        if !supported {
            assert!(
                observed.is_empty(),
                "wrong leader descriptor attributed in {mode}"
            );
            assert!(summary.metadata_failures >= 20, "mode {mode}");
            continue;
        }
        assert_eq!(observed.len(), 20, "mode {mode}");
        assert_eq!(
            observed
                .iter()
                .filter(|event| event.attribute("operation") == Some("read")
                    && event.attributes.get("bytes_read").and_then(Value::as_u64) == Some(1))
                .count(),
            10
        );
        assert!(summary.metadata_failures <= 1, "mode {mode}: {summary:?}");
    }
    assert_eq!(std::fs::read_to_string(&input).unwrap(), secret);
    let (_, summary) = capture(
        &[
            binary.to_str().unwrap(),
            "leader-wait",
            input.to_str().unwrap(),
        ],
        Duration::from_millis(200),
    );
    assert_eq!(summary.stop_reason, StopReason::DurationLimit);
    assert_eq!(summary.root_exit_signal, Some(libc::SIGKILL));
    assert!(!std::path::Path::new(&format!("/proc/{}", summary.root_pid)).exists());
}

#[test]
fn observes_real_command_lifecycle_and_cleans_up_a_deadline() {
    let (events, summary) = capture(&["/bin/true"], Duration::from_secs(2));
    assert_eq!(events.first().unwrap().event_type, EventType::ProcessExec);
    assert_eq!(events.last().unwrap().event_type, EventType::ProcessExit);
    assert_eq!(summary.stop_reason, StopReason::Exited);
    assert_eq!(summary.root_exit_code, Some(0));
    assert_eq!(summary.metadata_failures, 0);
    let (_, summary) = capture(&["/bin/sleep", "10"], Duration::from_millis(50));
    assert_eq!(summary.stop_reason, StopReason::DurationLimit);
    assert_eq!(summary.root_exit_signal, Some(libc::SIGKILL));
    assert!(summary.elapsed_milliseconds < 2000);
}

#[test]
fn a_task_exit_after_its_wait_stop_retains_evidence_and_reports_the_omission() {
    std::thread::spawn(|| {
        let mut session = Session::spawn(
            CommandCaptureOptions {
                command: vec!["/bin/sleep".into(), "10".into()],
                session_id: "stale-stop".into(),
                duration: Duration::from_secs(5),
                max_tasks: 1,
                cancelled: Arc::new(AtomicBool::new(false)),
            },
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let root = session.summary.root_pid as i32;
        let deadline = Instant::now() + Duration::from_secs(2);
        let stale_stop = loop {
            assert!(Instant::now() < deadline);
            let Some((tid, status)) = system::wait_owned().unwrap() else {
                std::thread::sleep(Duration::from_micros(100));
                continue;
            };
            assert_eq!(tid, root);
            if libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGTRAP | 0x80 {
                break status;
            }
            session.handle(tid, status).unwrap();
        };
        let missing_metadata = io::Error::from_raw_os_error(libc::ENOENT);
        let missing_task = io::Error::from_raw_os_error(libc::ESRCH);
        assert!(!system::stop_disappeared(root, &missing_metadata));
        // A child metadata lookup can return ESRCH while its creator is still
        // stopped. The errno alone must not classify that live creator as gone.
        assert!(!system::stop_disappeared(root, &missing_task));
        system::kill_process(&session.tasks[&root].owner);
        let terminal = loop {
            assert!(Instant::now() < deadline);
            let Some(status) = system::wait(root).unwrap() else {
                std::thread::sleep(Duration::from_micros(100));
                continue;
            };
            if libc::WIFSIGNALED(status) {
                break status;
            }
            system::kill_stopped(root);
        };
        // The kernel stop really existed, but the target can die before its
        // syscall metadata is consumed. Deliver that stale stop first to make
        // the ESRCH race deterministic, then consume its saved terminal status.
        assert!(system::stop_disappeared(root, &missing_metadata));
        assert!(system::stop_disappeared(root, &missing_task));
        assert!(!system::stop_disappeared(
            root,
            &io::Error::from_raw_os_error(libc::EACCES)
        ));
        session.handle(root, stale_stop).unwrap();
        assert!(session.tasks.contains_key(&root));
        assert_eq!(session.summary.metadata_failures, 1);
        session.handle(root, terminal).unwrap();
        let mut events = Vec::new();
        while let Some(event) = session.next_event().unwrap() {
            events.push(event);
        }
        flowveil_events::batch::validate_batch(&events).unwrap();
        assert_eq!(session.summary.stop_reason, StopReason::Exited);
        assert_eq!(session.summary.root_exit_signal, Some(libc::SIGKILL));
        assert_eq!(events.first().unwrap().event_type, EventType::ProcessExec);
        assert_eq!(events.last().unwrap().event_type, EventType::ProcessExit);
    })
    .join()
    .unwrap();
}

#[test]
fn follows_a_fork_and_exec_without_reusing_parent_identity() {
    let (events, summary) = capture(
        &["/bin/sh", "-c", "/bin/true & wait"],
        Duration::from_secs(2),
    );
    assert!(summary.tasks_observed >= 2);
    let child = events
        .iter()
        .find(|event| event.event_type == EventType::ProcessFork)
        .unwrap();
    assert_eq!(
        child
            .process
            .as_ref()
            .unwrap()
            .parent_instance_id
            .as_deref(),
        Some(events[0].process_instance_id.as_str())
    );
    assert_ne!(child.process_instance_id, events[0].process_instance_id);
    assert_eq!(summary.stop_reason, StopReason::Exited);
}

#[test]
fn a_new_observed_lifetime_does_not_reuse_identical_kernel_metadata() {
    std::thread::spawn(|| {
        let mut session = Session::spawn(
            CommandCaptureOptions {
                command: vec!["/bin/sleep".into(), "10".into()],
                session_id: "generation".into(),
                duration: Duration::from_secs(2),
                max_tasks: 8,
                cancelled: Arc::new(AtomicBool::new(false)),
            },
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let tid = session.summary.root_pid as i32;
        let original = session.tasks[&tid].process.clone();
        let (same, owner) = session.new_process(tid, None).unwrap();
        assert_eq!(same.instance, original.instance);
        assert!(Arc::ptr_eq(&owner, &session.tasks[&tid].owner));

        // Simulate a completed lifetime leaving the active task table,
        // followed by identical PID/start ticks. No kernel PID recycling
        // or global process settings are needed to exercise this boundary.
        let mut previous = session.tasks.remove(&tid).unwrap();
        let (next, owner) = session.new_process(tid, None).unwrap();
        previous.process = next.clone();
        previous.owner = owner;
        session.tasks.insert(tid, previous);
        assert_eq!(next.context.pid, original.context.pid);
        assert_eq!(next.start_ticks, original.start_ticks);
        assert_ne!(next.instance, original.instance);
        // Session drop terminates and reaps the still-owned test command.
    })
    .join()
    .unwrap();
}

#[test]
fn event_and_completion_times_follow_the_capture_clock_after_a_wall_clock_step() {
    std::thread::spawn(|| {
        let mut session = Session::spawn(
            CommandCaptureOptions {
                command: vec!["/bin/sleep".into(), "10".into()],
                session_id: "clock-step".into(),
                duration: Duration::from_secs(5),
                max_tasks: 1,
                cancelled: Arc::new(AtomicBool::new(false)),
            },
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        // Model a capture that started under a different wall clock while
        // only two monotonic seconds elapsed. Never change the host clock.
        let anchor = "2020-01-01T00:00:00Z"
            .parse::<chrono::DateTime<Utc>>()
            .unwrap();
        session.summary.started_at = anchor;
        session.started = Instant::now() - Duration::from_secs(2);
        session.events.clear();
        let tid = session.summary.root_pid as i32;
        let process = session.tasks[&tid].process.clone();
        session.emit(&process, tid, EventType::ProcessExec, BTreeMap::new());
        let first = session.next_event().unwrap().unwrap();
        assert!(first.timestamp >= anchor + Duration::from_secs(2));
        assert!(first.timestamp < anchor + Duration::from_secs(3));
        assert_eq!(
            first.attribute("timestamp_basis"),
            Some("capture_start_plus_monotonic_elapsed")
        );
        session.terminate(StopReason::Cancelled);
        let mut previous = first.timestamp;
        while let Some(event) = session.next_event().unwrap() {
            assert!(event.timestamp >= previous);
            previous = event.timestamp;
        }
        let summary = session.summary();
        assert!(summary.finished_at.unwrap() >= previous);
        assert_eq!(
            (summary.finished_at.unwrap() - anchor).num_milliseconds() as u64,
            summary.elapsed_milliseconds
        );
        assert!(summary.elapsed_milliseconds < 3000);
    })
    .join()
    .unwrap();
}

#[test]
fn cancellation_and_task_limits_terminate_the_owned_tree() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut collector = CommandCollector::spawn(CommandCaptureOptions {
        command: vec!["/bin/sleep".into(), "10".into()],
        session_id: "cancelled".into(),
        duration: Duration::from_secs(10),
        max_tasks: 128,
        cancelled: cancelled.clone(),
    })
    .unwrap();
    collector.next_event().unwrap().unwrap();
    cancelled.store(true, Ordering::Relaxed);
    while collector.next_event().unwrap().is_some() {}
    assert_eq!(collector.summary().stop_reason, StopReason::Cancelled);
    assert_eq!(collector.summary().root_exit_signal, Some(libc::SIGKILL));
    assert!(collector.summary().elapsed_milliseconds < 2000);

    let mut collector = CommandCollector::spawn(CommandCaptureOptions {
        command: vec!["/bin/sh".into(), "-c".into(), "/bin/sleep 10 & wait".into()],
        session_id: "task-limit".into(),
        duration: Duration::from_secs(10),
        max_tasks: 1,
        cancelled: Arc::new(AtomicBool::new(false)),
    })
    .unwrap();
    while collector.next_event().unwrap().is_some() {}
    assert_eq!(collector.summary().stop_reason, StopReason::TaskLimit);
    assert!(collector.summary().elapsed_milliseconds < 2000);
}

#[test]
fn a_stalled_consumer_and_job_control_do_not_leave_running_commands() {
    let mut collector = CommandCollector::spawn(CommandCaptureOptions {
        command: vec!["/bin/sleep".into(), "10".into()],
        session_id: "stalled".into(),
        duration: Duration::from_millis(20),
        max_tasks: 128,
        cancelled: Arc::new(AtomicBool::new(false)),
    })
    .unwrap();
    let pid = collector.summary().root_pid;
    // Deliberately stop pulling so the bounded channel fills.
    std::thread::sleep(Duration::from_millis(500));
    assert!(!std::path::Path::new(&format!("/proc/{pid}/exe")).exists());
    let error = loop {
        match collector.next_event() {
            Err(error) => break error,
            Ok(None) => panic!("stalled capture must not report a complete stream"),
            Ok(Some(_)) => {}
        }
    };
    assert!(error.to_string().contains("stalled"));

    let mut collector = CommandCollector::spawn(CommandCaptureOptions {
        command: vec![
            "/bin/sh".into(),
            "-c".into(),
            "kill -STOP $$; sleep 10".into(),
        ],
        session_id: "job-control".into(),
        duration: Duration::from_secs(5),
        max_tasks: 128,
        cancelled: Arc::new(AtomicBool::new(false)),
    })
    .unwrap();
    let pid = collector.summary().root_pid;
    let error = loop {
        match collector.next_event() {
            Err(error) => break error,
            Ok(None) => panic!("job-control capture unexpectedly succeeded"),
            Ok(Some(_)) => {}
        }
    };
    assert!(error.to_string().contains("job-control"));
    drop(collector);
    assert!(!std::path::Path::new(&format!("/proc/{pid}/exe")).exists());
}

#[test]
fn real_file_socket_and_thread_observations_preserve_privacy_and_fd_attribution() {
    use std::io::Read;
    use std::net::{TcpListener, UdpSocket};
    let directory = tempfile::tempdir().unwrap();
    let binary = directory.path().join("tracee");
    let compiler = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let built = Command::new(compiler)
        .args(["--edition=2021", "-O"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/tracee.rs"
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
    check_thread_stop_before_parent_notification(binary.clone());
    for case in [
        CreationCase::ShortLived,
        CreationCase::CreatorKilled,
        CreationCase::ChildKilled,
        CreationCase::ChildKilledBeforeRegistration,
    ] {
        check_child_stop_before_creator_resolution(binary.clone(), case);
    }
    let input = directory.path().join("sensitive-input");
    let missing = directory.path().join("missing-input");
    let output = directory.path().join("local-output");
    let content = "PRIVATE-FILE-CONTENT-MUST-NOT-APPEAR-IN-EVENTS";
    std::fs::write(&input, content).unwrap();
    for mode in [
        "fresh",
        "existing",
        "stream_destination",
        "boundary_path",
        "boundary_ipv6",
        "thread",
        "udp",
        "failed_open",
        "failed_connect",
        "thread_exec",
        "thread_exec_busy",
    ] {
        let address = if mode == "boundary_ipv6" {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let tcp = TcpListener::bind(address).unwrap();
        tcp.set_nonblocking(true).unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let endpoint = match mode {
            "udp" => udp.local_addr().unwrap().to_string(),
            "failed_connect" => "127.0.0.1:0".into(),
            _ => tcp.local_addr().unwrap().to_string(),
        };
        let file = if mode == "failed_open" {
            &missing
        } else {
            &input
        };
        let (events, summary) = capture(
            &[
                "/usr/bin/env",
                "FLOWVEIL_TEST_SECRET=ENVIRONMENT-SECRET-MUST-NOT-APPEAR",
                binary.to_str().unwrap(),
                mode,
                file.to_str().unwrap(),
                &endpoint,
                output.to_str().unwrap(),
                "ARGUMENT-SECRET-MUST-NOT-APPEAR",
            ],
            Duration::from_secs(5),
        );
        assert_eq!(summary.stop_reason, StopReason::Exited, "mode {mode}");
        assert_eq!(summary.root_exit_code, Some(0), "mode {mode}");
        if matches!(mode, "thread_exec" | "thread_exec_busy") {
            // The exec destroys its old leader; a queued stop from that leader
            // may lose metadata before we consume it. That omission is real.
            let retired_tasks = if mode == "thread_exec_busy" { 12 } else { 1 };
            assert!(summary.metadata_failures <= retired_tasks, "mode {mode}");
        } else {
            assert_eq!(summary.metadata_failures, 0, "mode {mode}");
        }
        if matches!(mode, "thread" | "thread_exec" | "thread_exec_busy") {
            let tasks = if mode == "thread_exec_busy" { 13 } else { 2 };
            assert_eq!(summary.tasks_observed, tasks, "mode {mode}");
            assert!(events.iter().all(|event| {
                event.process_instance_id == events[0].process_instance_id
                    && event.event_type != EventType::ProcessFork
            }));
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event.event_type == EventType::ProcessExit)
                    .count(),
                1
            );
        }
        let encoded = serde_json::to_string(&events).unwrap();
        for secret in [
            content,
            "ENVIRONMENT-SECRET-MUST-NOT-APPEAR",
            "ARGUMENT-SECRET-MUST-NOT-APPEAR",
            "LOCAL-ONLY-FD-REUSE-CONTENT",
        ] {
            assert!(
                !encoded.contains(secret),
                "retained a secret in mode {mode}"
            );
        }
        if matches!(mode, "thread_exec" | "thread_exec_busy") {
            // /proc reports the resolved executable. On some distributions
            // /bin/true is a symlink to a shared coreutils binary.
            let expected = std::fs::canonicalize("/bin/true").unwrap();
            let last_exec = events
                .iter()
                .rfind(|event| event.event_type == EventType::ProcessExec)
                .expect("missing exec event");
            assert_eq!(
                std::path::Path::new(&last_exec.resource),
                expected,
                "mode {mode}"
            );
            if mode == "thread_exec_busy" {
                // Other threads must not monopolize waitpid while a ready
                // thread is trying to exec. The old global-only polling
                // retained thousands of loop events before serving that stop.
                assert!(
                    events.len() < 2000,
                    "exec starved behind {} events",
                    events.len()
                );
            }
            continue;
        }
        let reads: Vec<_> = events
            .iter()
            .filter(|event| {
                event.resource == file.to_str().unwrap()
                    && event.attribute("operation") == Some("read")
            })
            .collect();
        if mode == "failed_open" {
            assert!(reads.is_empty());
            assert!(events
                .iter()
                .any(|event| event.resource == file.to_str().unwrap()
                    && event.outcome == Outcome::Failure));
        } else {
            assert!(
                reads.iter().any(|event| event
                    .attributes
                    .get("bytes_read")
                    .and_then(Value::as_u64)
                    == Some(content.len() as u64)),
                "no real read for mode {mode}"
            );
        }
        if mode == "failed_connect" {
            assert!(events
                .iter()
                .any(|event| event.event_type == EventType::NetworkConnect
                    && event.outcome == Outcome::Failure));
            assert!(!events
                .iter()
                .any(|event| event.event_type == EventType::NetworkTransfer));
            continue;
        }
        let transfers: Vec<_> = events
            .iter()
            .filter(|event| {
                event.event_type == EventType::NetworkTransfer
                    && event.attribute("direction") == Some("outbound")
            })
            .collect();
        let sent: u64 = transfers
            .iter()
            .map(|event| event.attributes["bytes_sent"].as_u64().unwrap())
            .sum();
        let expected = if mode == "failed_open" {
            0
        } else {
            content.len() as u64
        };
        assert_eq!(sent, expected, "mode {mode}");
        assert!(transfers.iter().all(|event| event.resource == endpoint));
        let mut received = Vec::new();
        if mode == "udp" {
            let mut buffer = [0_u8; 1024];
            let length = udp.recv(&mut buffer).unwrap();
            received.extend_from_slice(&buffer[..length]);
        } else {
            let (mut stream, _) = tcp.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            stream.read_to_end(&mut received).unwrap();
        }
        assert_eq!(received.len() as u64, expected);
        if mode == "existing" {
            assert!(events
                .iter()
                .any(|event| event.resource == output.to_str().unwrap()
                    && event.attribute("operation") == Some("write")));
            let connected = events
                .iter()
                .position(|event| event.event_type == EventType::NetworkConnect)
                .unwrap();
            let accessed = events
                .iter()
                .position(|event| event.resource == input.to_str().unwrap())
                .unwrap();
            assert!(connected < accessed);
        }
    }
}

enum CreationCase {
    ShortLived,
    CreatorKilled,
    ChildKilled,
    ChildKilledBeforeRegistration,
}

fn check_child_stop_before_creator_resolution(binary: std::path::PathBuf, case: CreationCase) {
    std::thread::spawn(move || {
        let mut session = Session::spawn(
            CommandCaptureOptions {
                command: vec![binary.into_os_string(), "fork_lifecycle".into()],
                session_id: "early-exit".into(),
                duration: Duration::from_secs(5),
                max_tasks: 8,
                cancelled: Arc::new(AtomicBool::new(false)),
            },
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut early_child = None;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            assert!(Instant::now() < deadline, "fork timed out");
            let Some((tid, status)) = system::wait_owned().unwrap() else {
                std::thread::sleep(Duration::from_micros(50));
                continue;
            };
            if !session.tasks.contains_key(&tid) {
                early_child = Some((tid, status));
                continue;
            }
            if status >> 16 != libc::PTRACE_EVENT_FORK {
                session.handle(tid, status).unwrap();
                continue;
            }
            let child = system::event_message(tid).unwrap() as i32;
            let child_status = match early_child {
                Some((observed, status)) => {
                    assert_eq!(observed, child);
                    status
                }
                None => initial_stop(child).unwrap(),
            };
            if matches!(case, CreationCase::ChildKilledBeforeRegistration) {
                check_unresolved_child_death(session, child);
                return;
            }
            session.handle(child, child_status).unwrap();
            if matches!(case, CreationCase::ChildKilled) {
                check_unresolved_child_death(session, child);
                return;
            }
            if matches!(case, CreationCase::CreatorKilled) {
                // Model a creator killed before its notification can be
                // handled. The stopped child must still be drained after
                // the last known creator disappears, with an explicit gap.
                system::kill_process(&session.tasks[&tid].owner);
                break;
            }
            // Hold the real parent notification while allowing any resumed
            // child to exit. A newborn must stay stopped until its creator
            // is registered; otherwise the later notification reads a
            // zombie's missing /proc/PID/exe and aborts the entire capture.
            let child_deadline = Instant::now() + Duration::from_millis(100);
            while Instant::now() < child_deadline {
                let Some(child_status) = system::wait(child).unwrap() else {
                    std::thread::sleep(Duration::from_micros(100));
                    continue;
                };
                session.handle(child, child_status).unwrap();
                if libc::WIFEXITED(child_status) || libc::WIFSIGNALED(child_status) {
                    break;
                }
            }
            session.handle(tid, status).unwrap();
            break;
        }
        let mut events = Vec::new();
        while let Some(event) = session.next_event().unwrap() {
            events.push(event);
        }
        flowveil_events::batch::validate_batch(&events).unwrap();
        assert_eq!(session.summary.tasks_observed, 2);
        assert_eq!(session.summary.stop_reason, StopReason::Exited);
        assert!(session.summary.elapsed_milliseconds < 3000);
        let creator_dies = matches!(case, CreationCase::CreatorKilled);
        assert_eq!(session.summary.metadata_failures, u64::from(creator_dies));
        let fork = events
            .iter()
            .find(|e| e.event_type == EventType::ProcessFork)
            .unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|e| e.event_type == EventType::ProcessExit)
                .count(),
            2
        );
        if creator_dies {
            assert_eq!(session.summary.root_exit_signal, Some(libc::SIGKILL));
            assert!(fork.process.as_ref().unwrap().parent_instance_id.is_none());
            return;
        }
        assert_eq!(session.summary.root_exit_code, Some(0));
        assert_eq!(
            fork.process.as_ref().unwrap().parent_instance_id.as_deref(),
            Some(events[0].process_instance_id.as_str())
        );
    })
    .join()
    .unwrap();
}

fn check_unresolved_child_death(mut session: Session, child: i32) {
    let root = session.summary.root_pid;
    // The test has consumed this owned fork child's initial stop without
    // resuming or reaping it, so its PID still identifies this exact lifetime.
    let owner = system::open_process(child as u32).unwrap();
    system::kill_process(&owner);
    let deadline = Instant::now() + Duration::from_secs(2);
    let terminal = loop {
        assert!(Instant::now() < deadline, "child termination timed out");
        let Some(status) = system::wait(child).unwrap() else {
            std::thread::sleep(Duration::from_micros(100));
            continue;
        };
        if libc::WIFSIGNALED(status) {
            break status;
        }
        system::kill_stopped(child);
    };
    // Its creator's notification is deliberately still pending. Once a task
    // is reaped, the notification's numeric ID cannot establish a lifetime.
    // Stop before any later creation message can query that retired ID again.
    let error = session.handle(child, terminal).unwrap_err();
    assert!(error.to_string().contains("creation context"));
    drop(session);
    assert!(!std::path::Path::new(&format!("/proc/{root}")).exists());
}

fn check_thread_stop_before_parent_notification(binary: std::path::PathBuf) {
    std::thread::spawn(move || {
        let mut session = Session::spawn(
            CommandCaptureOptions {
                command: vec![binary.into_os_string(), "thread_lifecycle".into()],
                session_id: "early-thread".into(),
                duration: Duration::from_secs(5),
                max_tasks: 8,
                cancelled: Arc::new(AtomicBool::new(false)),
            },
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut early_child = None;
        let deadline = Instant::now() + Duration::from_secs(3);
        // Consume real kernel stops but deliberately process the child's
        // initial stop before the parent's clone notification.
        loop {
            assert!(Instant::now() < deadline, "thread creation timed out");
            let Some((tid, status)) = system::wait_owned().unwrap() else {
                std::thread::sleep(Duration::from_micros(50));
                continue;
            };
            if !session.tasks.contains_key(&tid) {
                early_child = Some((tid, status));
                continue;
            }
            if status >> 16 != libc::PTRACE_EVENT_CLONE {
                session.handle(tid, status).unwrap();
                continue;
            }
            let child = system::event_message(tid).unwrap() as i32;
            let child_status = match early_child {
                Some((observed, status)) => {
                    assert_eq!(observed, child);
                    status
                }
                None => initial_stop(child).unwrap(),
            };
            session.handle(child, child_status).unwrap();
            session.handle(tid, status).unwrap();
            break;
        }
        let mut events = Vec::new();
        while let Some(event) = session.next_event().unwrap() {
            events.push(event);
        }
        flowveil_events::batch::validate_batch(&events).unwrap();
        assert_eq!(session.summary.tasks_observed, 2);
        assert_eq!(session.summary.metadata_failures, 0);
        assert_eq!(session.summary.root_exit_code, Some(0));
        assert!(events.iter().all(|event| {
            event.process_instance_id == events[0].process_instance_id
                && event.event_type != EventType::ProcessFork
        }));
    })
    .join()
    .unwrap();
}

#[test]
fn dropping_a_capture_leaves_unrelated_children_alone_and_reaps_owned_children() {
    let mut unrelated = Command::new("/bin/sleep").arg("5").spawn().unwrap();
    let mut collector = CommandCollector::spawn(CommandCaptureOptions {
        command: ["/bin/sh", "-c", "/bin/sleep 10 & wait"]
            .into_iter()
            .map(OsString::from)
            .collect(),
        session_id: "drop-test".into(),
        duration: Duration::from_secs(5),
        max_tasks: 128,
        cancelled: Arc::new(AtomicBool::new(false)),
    })
    .unwrap();
    let root = collector.summary().root_pid;
    let mut child = None;
    while let Some(event) = collector.next_event().unwrap() {
        if event.event_type == EventType::ProcessFork {
            child = event.process.map(|process| process.pid);
            break;
        }
    }
    let child = child.unwrap();
    drop(collector);
    assert!(!std::path::Path::new(&format!("/proc/{root}")).exists());
    // The real parent can itself have died while the child was reaped by
    // its ptracer. A brief zombie reparenting interval is possible.
    let deadline = Instant::now() + Duration::from_secs(1);
    while std::path::Path::new(&format!("/proc/{child}/exe")).exists() && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(!std::path::Path::new(&format!("/proc/{child}/exe")).exists());
    assert!(unrelated.try_wait().unwrap().is_none());
    unrelated.kill().unwrap();
    unrelated.wait().unwrap();
}
