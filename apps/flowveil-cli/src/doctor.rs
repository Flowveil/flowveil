// Licensed under the Apache License, Version 2.0.

use serde_json::{json, Value};

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    any(target_env = "gnu", target_env = "musl")
)))]
pub fn native_probe() -> Value {
    json!({
        "status": "unsupported",
        "detail": "Native command capture currently requires Linux x86_64 (GNU or musl). Portable imports and reports remain available.",
        "checks": [],
    })
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    any(target_env = "gnu", target_env = "musl")
))]
pub fn native_probe() -> Value {
    match probe_command() {
        Ok(events) => json!({
            "status": "available",
            "detail": "Owned-command tracing and descriptor access passed for /bin/true. Target-specific permissions and complete event coverage are not established by this probe.",
            "checks": ["owned_command_trace", "pidfd_getfd_access", "supported_syscall_metadata", "clean_command_exit"],
            "observations_checked": events,
            "probe_command": "/bin/true",
            "maximum_seconds": 2,
        }),
        Err(error) => json!({
            "status": "failed",
            "detail": error.to_string(),
            "probe_command": "/bin/true",
            "maximum_seconds": 2,
        }),
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    any(target_env = "gnu", target_env = "musl")
))]
fn probe_command() -> crate::Result<usize> {
    use flowveil_collectors::{
        linux::{CommandCaptureOptions, CommandCollector, StopReason},
        Collector,
    };
    use flowveil_events::limits::{InputBudget, InputLimits};
    use std::sync::{atomic::AtomicBool, Arc};
    use std::time::Duration;

    let mut collector = CommandCollector::spawn(CommandCaptureOptions {
        command: vec!["/bin/true".into()],
        session_id: format!(
            "doctor-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_micros()
        ),
        duration: Duration::from_secs(2),
        max_tasks: 1,
        cancelled: Arc::new(AtomicBool::new(false)),
    })?;
    let mut budget = InputBudget::new(InputLimits {
        max_events: 128,
        max_bytes: 128 * 1024,
        ..InputLimits::default()
    });
    let mut count = 0;
    while let Some(event) = collector.next_event()? {
        event.validate()?;
        let encoded = serde_json::to_vec(&event)?;
        budget.add_bytes(encoded.len() + 1)?;
        budget.add_record(encoded.len() + 1)?;
        count += 1;
    }
    let summary = collector.summary();
    if summary.stop_reason != StopReason::Exited || summary.root_exit_code != Some(0) {
        return Err(format!(
            "probe command did not exit normally: {:?}, code {:?}, signal {:?}",
            summary.stop_reason, summary.root_exit_code, summary.root_exit_signal
        )
        .into());
    }
    if summary.metadata_failures != 0 {
        return Err(format!(
            "probe detected {} metadata omissions",
            summary.metadata_failures
        )
        .into());
    }
    Ok(count)
}
