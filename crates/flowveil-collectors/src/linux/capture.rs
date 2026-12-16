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
use std::ops::Bound::{Excluded, Unbounded};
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
    pub(super) allowlist: crate::allowlist::FileAllowlist,
    sequence: u64,
    process_sequence: u64,
    last_polled: i32,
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
        system::duplicate_fd(root, process.context.pid, 2).map_err(|error| invalid(&format!(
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
                excluded_file_events: 0,
                metadata_failures: 0,
                tasks_observed: 1,
                elapsed_milliseconds: 0,
            },
            allowlist: Default::default(),
            sequence: 0,
            process_sequence: 1,
            last_polled: 0,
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
        // Exclude before allocating evidence IDs or queueing the observation.
        if event_type == EventType::FileAccess
            && self
                .allowlist
                .excludes(&process.context.executable, &resource)
        {
            self.summary.excluded_file_events += 1;
            return;
        }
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
        match self.handle_status(tid, status) {
            Err(CollectorError::Io(error)) if system::stop_disappeared(tid, &error) => {
                // exit_group or a fatal signal can destroy a task after waitpid
                // returns its stop, before ptrace metadata is read. Keep its
                // stable ownership until the terminal wait status arrives and
                // disclose the lost observation instead of discarding evidence.
                if let Some(task) = self.tasks.get_mut(&tid) {
                    task.pending = None;
                }
                self.summary.metadata_failures += 1;
                Ok(())
            }
            result => result,
        }
    }

    fn handle_status(&mut self, tid: i32, status: i32) -> Result<(), CollectorError> {
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            if self.summary.stop_reason == StopReason::Running
                && self.tasks.get(&tid).is_none_or(|task| task.awaiting_parent)
            {
                // A creator notification can still be queued for this task.
                // Reaping it retires its numeric ID, so processing that later
                // notification could inspect a different process lifetime.
                // Stop before any further metadata lookup can use that ID.
                return Err(invalid(
                    "newly traced task exited before its creation context was resolved; capture is incomplete",
                ));
            }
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
            let (process, owner) = self.new_process(child, parent.as_ref()).map_err(|error| {
                // This lookup describes a different task than the parent's
                // current stop. Do not mistake its disappearance for a stale
                // parent stop and leave the still-live parent suspended.
                invalid(&format!(
                    "cannot inspect newly created task {child}: {error}"
                ))
            })?;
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
                    syscalls::check_task_creation(tid, number, arguments)?;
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

    fn wait_next(&mut self) -> io::Result<Option<(i32, i32)>> {
        if self.tasks.len() < 2 {
            return system::wait_owned();
        }
        // waitpid(-1) may repeatedly choose a busy task while another ready
        // thread waits to exec or finish. Poll one rotating owned task first;
        // the global wait still discovers new children. This adds at most one
        // syscall per iteration, without scanning all tasks or queuing reaped
        // statuses whose numeric IDs could be reused before handling them.
        let (&tid, _) = self
            .tasks
            .range((Excluded(self.last_polled), Unbounded))
            .next()
            .or_else(|| self.tasks.first_key_value())
            .unwrap();
        self.last_polled = tid;
        match system::wait(tid) {
            Ok(Some(status)) => return Ok(Some((tid, status))),
            Err(error) if error.raw_os_error() != Some(libc::ECHILD) => return Err(error),
            _ => {}
        }
        system::wait_owned()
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
            match self.wait_next() {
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
#[path = "capture_tests.rs"]
mod tests;
