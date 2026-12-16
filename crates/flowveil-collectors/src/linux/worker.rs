// Licensed under the Apache License, Version 2.0.

use super::capture::{CaptureSummary, CommandCaptureOptions, Session};
use crate::{allowlist::FileAllowlist, Collector, CollectorError};
use flowveil_events::SecurityEvent;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{sync_channel, Receiver, SyncSender, TrySendError},
    Arc,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

enum Message {
    Ready(CaptureSummary),
    Event(SecurityEvent),
}

type Worker = JoinHandle<Result<CaptureSummary, CollectorError>>;

/// The dedicated worker owns all ptrace children and waits only for its own
/// thread's children. A one-event channel bounds buffering and applies pressure
/// to the traced command when the consumer is slow. No worker persists beyond
/// this collector's lifetime.
pub struct CommandCollector {
    receiver: Option<Receiver<Message>>,
    worker: Option<Worker>,
    aborted: Arc<AtomicBool>,
    summary: CaptureSummary,
    finished: bool,
}

impl CommandCollector {
    pub fn spawn(options: CommandCaptureOptions) -> Result<Self, CollectorError> {
        Self::spawn_with_allowlist(options, FileAllowlist::default())
    }

    pub fn spawn_with_allowlist(
        options: CommandCaptureOptions,
        allowlist: FileAllowlist,
    ) -> Result<Self, CollectorError> {
        let (sender, receiver) = sync_channel(1);
        let aborted = Arc::new(AtomicBool::new(false));
        let worker_abort = aborted.clone();
        let worker = std::thread::Builder::new()
            .name("flowveil-capture".into())
            .spawn(move || run(options, worker_abort, sender, allowlist))?;
        if let Ok(Message::Ready(summary)) = receiver.recv() {
            return Ok(Self {
                receiver: Some(receiver),
                worker: Some(worker),
                aborted,
                summary,
                finished: false,
            });
        }
        aborted.store(true, Ordering::Relaxed);
        drop(receiver);
        join(worker)?;
        Err(invalid("capture worker stopped during startup"))
    }

    /// Final once next_event returns None; earlier values describe startup and
    /// the number of observations delivered to the consumer so far.
    pub fn summary(&self) -> &CaptureSummary {
        &self.summary
    }
}

impl Collector for CommandCollector {
    fn next_event(&mut self) -> Result<Option<SecurityEvent>, CollectorError> {
        if self.finished {
            return Ok(None);
        }
        match self.receiver.as_ref().unwrap().recv() {
            Ok(Message::Event(event)) => {
                self.summary.events_emitted += 1;
                Ok(Some(event))
            }
            Ok(Message::Ready(_)) => Err(invalid("duplicate capture startup message")),
            Err(_) => {
                let worker = self
                    .worker
                    .take()
                    .ok_or_else(|| invalid("capture previously failed"))?;
                // The join result carries terminal errors independently of the
                // bounded event channel, so a full channel cannot lose a cause.
                self.summary = join(worker)?;
                self.finished = true;
                Ok(None)
            }
        }
    }
}

impl Drop for CommandCollector {
    fn drop(&mut self) {
        self.aborted.store(true, Ordering::Relaxed);
        // Disconnect first so a worker blocked on a full channel can clean up.
        self.receiver.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run(
    options: CommandCaptureOptions,
    aborted: Arc<AtomicBool>,
    sender: SyncSender<Message>,
    allowlist: FileAllowlist,
) -> Result<CaptureSummary, CollectorError> {
    let mut session = Session::spawn(options, aborted)?;
    session.allowlist = allowlist;
    sender
        .send(Message::Ready(session.summary().clone()))
        .map_err(|_| invalid("capture consumer disconnected"))?;
    while let Some(event) = session.next_event()? {
        forward(&session, &sender, event)?;
    }
    // Session is dropped and the ptrace thread exits before the caller receives
    // this result, ensuring cleanup also precedes delivery of an error.
    Ok(session.summary().clone())
}

fn forward(
    session: &Session,
    sender: &SyncSender<Message>,
    event: SecurityEvent,
) -> Result<(), CollectorError> {
    let mut pending = Message::Event(event);
    let waiting = Instant::now();
    loop {
        match sender.try_send(pending) {
            Ok(()) => return Ok(()),
            Err(TrySendError::Disconnected(_)) => {
                return Err(invalid("capture consumer disconnected"))
            }
            Err(TrySendError::Full(message)) => pending = message,
        }
        if session.cancellation_due() && waiting.elapsed() >= Duration::from_millis(250) {
            return Err(invalid(
                "capture cancelled or timed out while its output consumer was stalled",
            ));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn join(worker: Worker) -> Result<CaptureSummary, CollectorError> {
    worker
        .join()
        .map_err(|_| invalid("capture worker panicked; observations are incomplete"))?
}

fn invalid(message: &str) -> CollectorError {
    CollectorError::Invalid(message.into())
}
