// Licensed under the Apache License, Version 2.0.

use super::{
    process::{self, Process},
    syscalls::{self, Observation, Pending},
    system,
};
use crate::{Collector, CollectorError};
use chrono::Utc;
use flowveil_events::{EventSource, EventType, Outcome, SecurityEvent, SCHEMA_VERSION};
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

pub use crate::recording::COMMAND_COLLECTOR as COLLECTOR;

pub struct CommandCaptureOptions {
    pub command: Vec<OsString>,
    pub session_id: String,
    pub duration: Duration,
    pub max_tasks: usize,
    pub cancelled: Arc<AtomicBool>,
}

pub use crate::recording::{CaptureSummary, StopReason};

struct Task {
    owner: Arc<OwnedFd>,
    process: Process,
    parent: Option<Process>,
    newborn: bool,
    // Its initial stop arrived before the creator's fork/clone notification.
    // Keep it stopped so its executable and lifetime cannot disappear first.
    awaiting_parent: bool,
    pending: Option<Pending>,
}

/// Observes only a command started by this collector and its traced descendants.
/// Dropping it terminates still-owned tasks. It never attaches to existing PIDs.
pub(super) struct Session {
    tasks: BTreeMap<i32, Task>,
    events: VecDeque<SecurityEvent>,
    summary: CaptureSummary,
    sequence: u64,
    process_sequence: u64,
    started: Instant,
    deadline: Instant,
    cleanup_deadline: Option<Instant>,
    max_tasks: usize,
    cancelled: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
}

impl Session {
    pub fn spawn(
        options: CommandCaptureOptions,
        aborted: Arc<AtomicBool>,
    ) -> Result<Self, CollectorError> {
        if options.command.is_empty() {
            return Err(invalid("a command is required"));
        }
        if options.duration.is_zero() || options.duration > Duration::from_secs(3600) {
            return Err(invalid(
                "capture duration must be positive and at most one hour",
            ));
        }
        if options.max_tasks == 0 || options.max_tasks > 1024 {
            return Err(invalid("max_tasks must be between 1 and 1024"));
        }
        if options.session_id.is_empty()
            || options.session_id.len() > 128
            || !options
                .session_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(invalid(
                "session ID must contain 1–128 ASCII letters, digits, hyphens or underscores",
            ));
        }
        if options.cancelled.load(Ordering::Relaxed) || aborted.load(Ordering::Relaxed) {
            return Err(invalid("capture cancelled before command launch"));
        }
        let started = Instant::now();
        let started_at = Utc::now();
        let mut command = Command::new(&options.command[0]);
        command
            .args(&options.command[1..])
            .stdin(Stdio::null())
            // Preserve target output without mixing it into JSON summary stdout.
            .stdout(Stdio::from(std::io::stderr().as_fd().try_clone_to_owned()?))
            .stderr(Stdio::inherit())
            .process_group(0);
        let parent = std::process::id();
        // SAFETY: the post-fork closure invokes only the launch guard's syscalls
        // and errno handling, then returns for exec. It does not allocate or
        // acquire locks.
        unsafe {
            command.pre_exec(move || system::trace_me(parent));
        }
        let child = command.spawn()?;
        let root = child.id() as i32;
        let mut guard = StartupGuard(Some(root));
        let status = initial_stop(root)?;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            guard.0 = None;
            return Err(invalid("command exited before its initial trace stop"));
        }
        if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != libc::SIGTRAP {
            return Err(invalid("unexpected command startup stop"));
        }
        system::options(root)?;
        let process = process::snapshot(root, &format!("{}:process:1", options.session_id), None)?;
        system::duplicate_fd(process.context.pid, 2).map_err(|error| invalid(&format!(
            "command capture requires pidfd_getfd access (Linux 5.6+ and ptrace permission): {error}"
        )))?;
        let owner = Arc::new(system::open_process(process.context.pid)?);
        let mut capture = Self {
            tasks: BTreeMap::new(),
            events: VecDeque::new(),
            summary: CaptureSummary {
                collector: COLLECTOR.into(),
                session_id: options.session_id,
                root_pid: process.context.pid,
                root_executable: process.context.executable.clone(),
                started_at,
                finished_at: None,
                stop_reason: StopReason::Running,
                root_exit_code: None,
                root_exit_signal: None,
                events_emitted: 0,
                metadata_failures: 0,
                tasks_observed: 1,
                elapsed_milliseconds: 0,
            },
            sequence: 0,
            process_sequence: 1,
            started,
            deadline: started + options.duration,
            cleanup_deadline: None,
            max_tasks: options.max_tasks,
            cancelled: options.cancelled,
            aborted,
        };
        capture.emit(&process, root, EventType::ProcessExec, BTreeMap::new());
        capture.tasks.insert(
            root,
            Task {
                owner,
                process,
                parent: None,
                newborn: false,
                awaiting_parent: false,
                pending: None,
            },
        );
        guard.0 = None;
        system::resume(root, 0)?;
        Ok(capture)
    }

    pub fn summary(&self) -> &CaptureSummary {
        &self.summary
    }

    pub(super) fn cancellation_due(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
            || self.aborted.load(Ordering::Relaxed)
            || Instant::now() >= self.deadline
    }

    fn emit(
        &mut self,
        process: &Process,
        tid: i32,
        kind: EventType,
        attributes: BTreeMap<String, serde_json::Value>,
    ) {
        self.emit_observation(
            tid,
            Observation {
                process: process.clone(),
                event_type: kind,
                resource: process.context.executable.clone(),
                outcome: Outcome::Success,
                attributes,
            },
        );
    }

    fn emit_observation(&mut self, tid: i32, observation: Observation) {
        let Observation {
            process,
            event_type,
            resource,
            outcome,
            mut attributes,
        } = observation;
        self.sequence += 1;
        attributes.insert("thread_id".into(), json!(tid));
        attributes.insert("linux_start_ticks".into(), json!(process.start_ticks));
        attributes.insert(
            "timestamp_basis".into(),
            json!("capture_start_plus_monotonic_elapsed"),
        );
        self.events.push_back(SecurityEvent {
            schema_version: SCHEMA_VERSION.into(),
            event_id: format!("ptrace:{}:{}", self.summary.session_id, self.sequence),
            timestamp: self.summary.started_at + self.started.elapsed(),
            event_type,
            application_id: process.context.executable.clone(),
            process_instance_id: process.instance.clone(),
            resource,
            source: Some(EventSource {
                collector: COLLECTOR.into(),
                session_id: self.summary.session_id.clone(),
                sequence: Some(self.sequence),
                synthetic: false,
            }),
            process: Some(process.context.clone()),
            outcome,
            attributes,
        });
    }

    fn terminate(&mut self, reason: StopReason) {
        if self.summary.stop_reason != StopReason::Running {
            return;
        }
        self.summary.stop_reason = reason;
        self.cleanup_deadline = Some(Instant::now() + Duration::from_secs(2));
        for task in self.tasks.values() {
            system::kill_process(&task.owner);
        }
    }

    fn handle(&mut self, tid: i32, status: i32) -> Result<(), CollectorError> {
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            if tid as u32 == self.summary.root_pid {
                self.summary.root_exit_code =
                    libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status));
                self.summary.root_exit_signal =
                    libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status));
            }
            let Some(task) = self.tasks.remove(&tid) else {
                self.summary.metadata_failures += 1;
                return Ok(());
            };
            let process = task.process;
            let others = self
                .tasks
                .values()
                .any(|task| task.process.instance == process.instance);
            if !others {
                self.emit(
                    &process,
                    tid,
                    EventType::ProcessExit,
                    BTreeMap::from([("wait_status".into(), json!(status))]),
                );
            }
            return Ok(());
        }
        if !libc::WIFSTOPPED(status) {
            return Err(invalid("unexpected wait status"));
        }
        if self.summary.stop_reason != StopReason::Running {
            // A stop queued before SIGKILL can be returned after its task has
            // begun exiting. Do not read dying syscall/process metadata. Every
            // stop still belongs to this tracer; ptrace checks that ownership.
            system::kill_stopped(tid);
            return Ok(());
        }
        let signal = libc::WSTOPSIG(status);
        let event = status >> 16;
        if event == libc::PTRACE_EVENT_EXEC {
            let former_tid = i32::try_from(system::event_message(tid)?)
                .map_err(|_| invalid("former exec TID exceeds supported range"))?;
            if former_tid != tid {
                let task = self
                    .tasks
                    .remove(&former_tid)
                    .ok_or_else(|| invalid("exec for an untracked former task"))?;
                self.tasks.insert(tid, task);
            }
            let process = self.refresh_process(tid)?;
            let task = self.tasks.get_mut(&tid).unwrap();
            task.process = process.clone();
            task.pending = None;
            task.newborn = false;
            self.emit(&process, tid, EventType::ProcessExec, BTreeMap::new());
            return self.resume(tid, 0);
        }
        if !self.tasks.contains_key(&tid) {
            // An auto-attached child can report its initial stop before its
            // parent's fork event, or after that parent has been killed.
            let (process, owner) = self.new_process(tid, None)?;
            self.tasks.insert(
                tid,
                Task {
                    owner,
                    process,
                    parent: None,
                    newborn: true,
                    awaiting_parent: true,
                    pending: None,
                },
            );
            self.summary.tasks_observed += 1;
            if self.tasks.len() > self.max_tasks {
                self.terminate(StopReason::TaskLimit);
            }
        }
        if self.summary.stop_reason != StopReason::Running {
            system::kill_stopped(tid);
            return Ok(());
        }
        if self
            .tasks
            .get(&tid)
            .is_some_and(|task| task.awaiting_parent)
        {
            return Ok(());
        }
        if matches!(
            event,
            libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK | libc::PTRACE_EVENT_CLONE
        ) {
            let child = i32::try_from(system::event_message(tid)?)
                .map_err(|_| invalid("child PID exceeds supported range"))?;
            let parent = self.tasks.get(&tid).map(|task| task.process.clone());
            let (process, owner) = self.new_process(child, parent.as_ref())?;
            let initial_stop_received = self
                .tasks
                .get(&child)
                .is_some_and(|task| task.awaiting_parent);
            if let Some(task) = self.tasks.get_mut(&child) {
                task.owner = owner;
                task.process = process;
                task.parent = parent;
                task.awaiting_parent = false;
            } else {
                self.tasks.insert(
                    child,
                    Task {
                        owner,
                        process,
                        parent,
                        newborn: true,
                        awaiting_parent: false,
                        pending: None,
                    },
                );
                self.summary.tasks_observed += 1;
            }
            if self.tasks.len() > self.max_tasks {
                self.terminate(StopReason::TaskLimit);
            }
            if initial_stop_received && self.summary.stop_reason == StopReason::Running {
                self.resume_newborn(child)?;
            }
            return self.resume(tid, 0);
        }
        if self.tasks.get(&tid).is_some_and(|task| task.newborn) {
            return self.resume_newborn(tid);
        }
        if signal == libc::SIGTRAP | 0x80 {
            match system::syscall(tid)? {
                system::SyscallStop::Entry { number, arguments } => {
                    self.tasks.get_mut(&tid).unwrap().pending = None;
                    if syscalls::interesting(number) {
                        let pending = self.refresh_process(tid).and_then(|process| {
                            self.tasks.get_mut(&tid).unwrap().process = process.clone();
                            syscalls::begin(tid, number, arguments, process)
                        });
                        match pending {
                            Ok(pending) => self.tasks.get_mut(&tid).unwrap().pending = pending,
                            Err(_) => self.summary.metadata_failures += 1,
                        }
                    }
                }
                system::SyscallStop::Exit { result } => {
                    if let Some(pending) = self.tasks.get_mut(&tid).unwrap().pending.take() {
                        match syscalls::finish(tid, pending, result) {
                            Ok(Some(event)) => self.emit_observation(tid, event),
                            Ok(None) => {}
                            Err(_) => self.summary.metadata_failures += 1,
                        }
                    }
                }
                system::SyscallStop::Other => {}
            }
            return self.resume(tid, 0);
        }
        if system::is_group_stop(tid, signal)? {
            return Err(invalid(
                "job-control stops are unsupported by command capture; owned tasks were terminated",
            ));
        }
        self.resume(tid, signal)
    }

    fn resume_newborn(&mut self, tid: i32) -> Result<(), CollectorError> {
        let process = self.refresh_process(tid)?;
        let is_process = tid as u32 == process.context.pid;
        let task = self.tasks.get_mut(&tid).unwrap();
        task.process = process.clone();
        task.newborn = false;
        task.awaiting_parent = false;
        if is_process {
            self.emit(&process, tid, EventType::ProcessFork, BTreeMap::new());
        }
        self.resume(tid, 0)
    }

    fn new_process(
        &mut self,
        tid: i32,
        parent: Option<&Process>,
    ) -> io::Result<(Process, Arc<OwnedFd>)> {
        let sequence = self
            .process_sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("process sequence exhausted"))?;
        let instance = format!("{}:process:{sequence}", self.summary.session_id);
        let mut process = process::snapshot(tid, &instance, parent)?;
        if let Some(task) = self
            .tasks
            .values()
            .find(|task| task.process.context.pid == process.context.pid)
        {
            let known = &task.process;
            if known.start_ticks != process.start_ticks {
                return Err(io::Error::other("live process start ticks changed"));
            }
            process.instance.clone_from(&known.instance);
            if process.context.parent_instance_id.is_none() {
                process.context.parent_instance_id = known.context.parent_instance_id.clone();
            }
            return Ok((process, task.owner.clone()));
        }
        let owner = Arc::new(system::open_process(process.context.pid)?);
        // Distinct observed lifetimes never share an instance, even if Linux
        // reuses a PID within one start-tick interval. Live threads share the
        // existing instance and kernel ownership handle above.
        self.process_sequence = sequence;
        Ok((process, owner))
    }

    fn refresh_process(&self, tid: i32) -> io::Result<Process> {
        let task = self
            .tasks
            .get(&tid)
            .ok_or_else(|| io::Error::other("metadata for an untracked task"))?;
        let known = &task.process;
        let mut process = process::snapshot(tid, &known.instance, task.parent.as_ref())?;
        if process.context.pid != known.context.pid || process.start_ticks != known.start_ticks {
            return Err(io::Error::other("tracked process identity changed"));
        }
        if process.context.parent_instance_id.is_none() {
            process.context.parent_instance_id = known.context.parent_instance_id.clone();
        }
        Ok(process)
    }

    fn resume(&self, tid: i32, signal: i32) -> Result<(), CollectorError> {
        if let Err(error) = system::resume(tid, signal) {
            // A concurrent SIGKILL can remove a ptrace stop before continuation.
            // Keep ownership until its terminal wait status is consumed.
            if error.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(error.into());
        }
        Ok(())
    }
}

impl Collector for Session {
    fn next_event(&mut self) -> Result<Option<SecurityEvent>, CollectorError> {
        let mut idle_polls = 0_u8;
        loop {
            if let Some(event) = self.events.pop_front() {
                self.summary.events_emitted += 1;
                return Ok(Some(event));
            }
            if self.cancelled.load(Ordering::Relaxed) || self.aborted.load(Ordering::Relaxed) {
                self.terminate(StopReason::Cancelled);
            }
            if Instant::now() >= self.deadline {
                self.terminate(StopReason::DurationLimit);
            }
            if self
                .cleanup_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Err(invalid(
                    "owned command did not terminate within cleanup deadline",
                ));
            }
            match system::wait_owned() {
                Ok(Some((tid, status))) => {
                    idle_polls = 0;
                    self.handle(tid, status)?;
                }
                Ok(None) => {
                    if self.summary.stop_reason == StopReason::Running
                        && !self.tasks.is_empty()
                        && self.tasks.values().all(|task| task.awaiting_parent)
                    {
                        // Every known creator is gone; no creation notification
                        // can release these initial stops. Preserve the owned
                        // children, explicitly recording missing parent context.
                        let children: Vec<_> = self.tasks.keys().copied().collect();
                        for child in children {
                            self.summary.metadata_failures += 1;
                            self.resume_newborn(child)?;
                        }
                        continue;
                    }
                    idle_polls = idle_polls.saturating_add(1);
                    // A just-resumed command often reaches its next syscall
                    // within microseconds. Avoid imposing a fixed sleep on each
                    // stop, then back off for sleeping or CPU-bound commands.
                    match idle_polls {
                        1..=8 => std::hint::spin_loop(),
                        9..=16 => std::thread::yield_now(),
                        17..=32 => std::thread::sleep(Duration::from_micros(50)),
                        _ => std::thread::sleep(Duration::from_millis(1)),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {
                    // No owned/traced children remain, including auto-attached
                    // children whose parent died before its fork notification.
                    self.summary.metadata_failures += self.tasks.len() as u64;
                    self.tasks.clear();
                    if self.summary.stop_reason == StopReason::Running {
                        self.summary.stop_reason = StopReason::Exited;
                    }
                    let elapsed = self.started.elapsed();
                    self.summary.finished_at = Some(self.summary.started_at + elapsed);
                    self.summary.elapsed_milliseconds = elapsed.as_millis() as u64;
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        for task in self.tasks.values() {
            system::kill_process(&task.owner);
        }
        reap_owned();
    }
}

struct StartupGuard(Option<i32>);
impl Drop for StartupGuard {
    fn drop(&mut self) {
        if let Some(tid) = self.0 {
            // SAFETY: the initial command has never been resumed and its
            // terminal wait has not been consumed, so this PID cannot be reused.
            unsafe {
                libc::kill(tid, libc::SIGKILL);
            }
            reap_owned();
        }
    }
}

fn initial_stop(tid: i32) -> io::Result<i32> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = system::wait(tid)? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("command startup stop timed out"));
        }
        std::thread::sleep(Duration::from_micros(100));
    }
}

fn reap_owned() {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match system::wait_owned() {
            Ok(Some((tid, status))) if libc::WIFSTOPPED(status) => system::kill_stopped(tid),
            Ok(Some(_)) => {}
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => return,
            _ => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    // Exiting this dedicated thread also triggers PTRACE_O_EXITKILL for any
    // tasks still blocked in the kernel, including an unreported fork child.
}

fn invalid(message: &str) -> CollectorError {
    CollectorError::Invalid(message.into())
}

#[cfg(test)]
mod tests {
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
        check_child_stop_before_creator_resolution(binary.clone(), false);
        check_child_stop_before_creator_resolution(binary.clone(), true);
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
            assert_eq!(summary.metadata_failures, 0, "mode {mode}");
            if matches!(mode, "thread" | "thread_exec") {
                assert_eq!(summary.tasks_observed, 2, "mode {mode}");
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
            if mode == "thread_exec" {
                assert!(events
                    .iter()
                    .any(|event| event.event_type == EventType::ProcessExec
                        && event.resource.ends_with("/true")));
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

    fn check_child_stop_before_creator_resolution(binary: std::path::PathBuf, creator_dies: bool) {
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
                session.handle(child, child_status).unwrap();
                if creator_dies {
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
        while std::path::Path::new(&format!("/proc/{child}/exe")).exists()
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!std::path::Path::new(&format!("/proc/{child}/exe")).exists());
        assert!(unrelated.try_wait().unwrap().is_none());
        unrelated.kill().unwrap();
        unrelated.wait().unwrap();
    }
}
