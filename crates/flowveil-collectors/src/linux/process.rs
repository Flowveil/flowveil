// Licensed under the Apache License, Version 2.0.

use flowveil_events::ProcessContext;
use std::fs::File;
use std::io::{self, Read};

#[derive(Clone)]
pub(super) struct Process {
    pub instance: String,
    pub context: ProcessContext,
    pub start_ticks: u64,
}

pub(super) fn snapshot(tid: i32, instance: &str, parent: Option<&Process>) -> io::Result<Process> {
    let status = read_bounded(&format!("/proc/{tid}/status"))?;
    let pid = status_number(&status, "Tgid:", 0)?;
    let user_id = status_number(&status, "Uid:", 1)?;
    let stat = read_bounded(&format!("/proc/{pid}/stat"))?;
    let start_ticks = start_ticks(&stat)?;
    let executable = std::fs::read_link(format!("/proc/{tid}/exe"))?
        .into_os_string()
        .into_string()
        .map_err(|_| io::Error::other("non-UTF8 executable identity"))?;
    Ok(Process {
        instance: instance.into(),
        context: ProcessContext {
            pid,
            executable,
            parent_instance_id: parent.and_then(|parent| {
                if parent.context.pid == pid {
                    return parent.context.parent_instance_id.clone();
                }
                Some(parent.instance.clone())
            }),
            user_id: Some(user_id),
            // Boot-relative ticks are retained as metadata, without guessing a
            // wall-clock start time from mutable clock offsets. The capture
            // assigns a distinct instance to each observed process lifetime.
            started_at: None,
        },
        start_ticks,
    })
}

fn read_bounded(path: &str) -> io::Result<String> {
    let mut text = String::new();
    File::open(path)?
        .take(16 * 1024 + 1)
        .read_to_string(&mut text)?;
    if text.len() > 16 * 1024 {
        return Err(io::Error::other("process metadata exceeds 16 KiB"));
    }
    Ok(text)
}

fn status_number(status: &str, key: &str, index: usize) -> io::Result<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .and_then(|value| value.split_whitespace().nth(index))
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::other(format!("missing process {key}")))
}

fn start_ticks(stat: &str) -> io::Result<u64> {
    // The comm field may contain spaces, ')' and newlines. Its last ')' closes
    // field 2; fields 3 onward are fixed scalar kernel metadata.
    stat.rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .and_then(|ticks| ticks.parse().ok())
        .ok_or_else(|| io::Error::other("missing process start ticks"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_own_process_identity_without_command_arguments_or_environment() {
        let process = snapshot(std::process::id() as i32, "test", None).unwrap();
        assert_eq!(process.context.pid, std::process::id());
        assert!(process.start_ticks > 0);
        assert!(process.context.parent_instance_id.is_none());
        assert!(process.context.started_at.is_none());
    }

    #[test]
    fn parses_start_ticks_after_a_comm_containing_spaces_and_parentheses() {
        let stat = format!("1 (odd ) name\n) S {} 123456 99", "0 ".repeat(18));
        assert_eq!(start_ticks(&stat).unwrap(), 123456);
        assert!(start_ticks("incomplete").is_err());
    }
}
