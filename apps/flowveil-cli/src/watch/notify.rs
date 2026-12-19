// Licensed under the Apache License, Version 2.0.

// The system receives a constant message, even when the dashboard contains
// sensitive observations. No captured text enters AppleScript or argv.
use super::*;
use std::process::Child;

const COOLDOWN: Duration = Duration::from_secs(300);
const NOTIFICATION: &str = r#"use framework "Foundation"
use scripting additions
on run messages
    set preferred to (current application's NSLocale's preferredLanguages()'s firstObject()) as text
    if preferred is "zh" or preferred starts with "zh-" then
        set bodyText to item 2 of messages
    else
        set bodyText to item 1 of messages
    end if
    display notification bodyText with title "Flowveil"
end run"#;
const ALERT: [&str; 2] = [
    "High-priority activity detected. Review Alerts in your local dashboard.",
    "发现高优先级活动，请打开本地仪表盘查看告警。",
];
const TEST: [&str; 2] = [
    "Test notification from your local monitor.",
    "这是本地监控发出的测试通知。",
];

#[derive(Default, Serialize)]
pub(super) struct Notifier {
    pub enabled: bool,
    submitted: u64,
    failed: u64,
    limited: u64,
    #[serde(skip)]
    pending: bool,
    #[serde(skip)]
    last: Option<Instant>,
    #[serde(skip)]
    child: Option<(Child, Instant)>,
}

impl Notifier {
    pub fn request(&mut self) {
        self.pending = self.enabled;
    }

    fn start(&mut self, messages: [&'static str; 2]) -> bool {
        if self.child.is_some() {
            return false;
        }
        let result = Command::new("/usr/bin/osascript")
            .args(["-e", NOTIFICATION])
            .args(messages)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match result {
            Ok(child) => {
                self.child = Some((child, Instant::now()));
                true
            }
            Err(_) => {
                self.failed += 1;
                false
            }
        }
    }

    pub fn control(&mut self, cmd: u8) -> &'static str {
        match cmd {
            b'+' => {
                self.enabled = true;
                "Notifications on"
            }
            b'-' => {
                self.enabled = false;
                self.pending = false;
                "Notifications off"
            }
            b't' if self.start(TEST) => "Test requested. Check Notification Center.",
            _ => "Notification test unavailable",
        }
    }

    // Poll from the control loop, including during a pause. Never block a
    // sample waiting for macOS to acknowledge or display a notification.
    pub fn poll(&mut self) {
        if let Some((child, started)) = &mut self.child {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if status.success() {
                        self.submitted += 1;
                    } else {
                        self.failed += 1;
                    }
                    self.child = None;
                }
                Ok(None) if started.elapsed() < Duration::from_secs(10) => (),
                _ => self.cancel(),
            }
        }
        if std::mem::take(&mut self.pending) && self.enabled {
            if self.child.is_some() || self.last.is_some_and(|last| last.elapsed() < COOLDOWN) {
                self.limited += 1;
            } else {
                self.last = Some(Instant::now());
                self.start(ALERT);
            }
        }
    }

    fn cancel(&mut self) {
        if let Some((mut child, _)) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
            self.failed += 1;
        }
    }
}

impl Drop for Notifier {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn opt_in_throttle_and_disable_clear_pending() {
        let mut n = Notifier::default();
        n.request();
        assert!(!n.pending);
        n.control(b'+');
        n.last = Some(Instant::now());
        n.request();
        n.request();
        n.poll();
        assert_eq!(n.limited, 1);
        assert!(n.child.is_none());
        n.request();
        n.control(b'-');
        assert!(!n.pending && !n.enabled);
    }
}
