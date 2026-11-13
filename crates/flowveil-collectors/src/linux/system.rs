// Licensed under the Apache License, Version 2.0.

//! The small unsafe boundary used by command-owned tracing. No process writes,
//! injected syscalls, or register modifications are performed.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub(super) enum SyscallStop {
    Entry { number: u64, arguments: [u64; 6] },
    Exit { result: i64 },
    Other,
}

/// Runs after fork, before exec. Keep this path allocation- and lock-free.
pub(super) fn trace_me(parent: u32) -> io::Result<()> {
    // SAFETY: prctl receives only scalar values. Arm the parent-thread death
    // signal before TRACEME so ordinary launches are protected before the
    // tracer reaches the initial stop and enables PTRACE_O_EXITKILL.
    let result = unsafe {
        libc::syscall(
            libc::SYS_prctl,
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: getppid has no memory arguments and is async-signal-safe. If the
    // recorder died before the signal was armed, fail before executing its
    // target. The worker cannot return normally while Command::spawn waits.
    if unsafe { libc::getppid() } as u32 != parent {
        return Err(io::Error::from_raw_os_error(libc::ECHILD));
    }
    ptrace(libc::PTRACE_TRACEME.into(), 0, 0, 0).map(|_| ())
}

pub(super) fn options(tid: i32) -> io::Result<()> {
    let options = libc::PTRACE_O_TRACESYSGOOD
        | libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEEXEC
        | libc::PTRACE_O_EXITKILL;
    ptrace(libc::PTRACE_SETOPTIONS.into(), tid, 0, options as usize).map(|_| ())
}

pub(super) fn resume(tid: i32, signal: i32) -> io::Result<()> {
    ptrace(libc::PTRACE_SYSCALL.into(), tid, 0, signal as usize).map(|_| ())
}

/// Group stops cannot be preserved with PTRACE_SYSCALL on a TRACEME child.
/// Detect them instead of silently allowing a stopped command to keep running.
pub(super) fn is_group_stop(tid: i32, signal: i32) -> io::Result<bool> {
    if !matches!(
        signal,
        libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU
    ) {
        return Ok(false);
    }
    // SAFETY: siginfo_t is an ABI output structure; zero is a valid initial
    // representation. Only the return status is inspected.
    let mut info: libc::siginfo_t = unsafe { zeroed() };
    match ptrace(
        libc::PTRACE_GETSIGINFO.into(),
        tid,
        0,
        (&mut info as *mut libc::siginfo_t) as usize,
    ) {
        Ok(_) => Ok(false),
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => Ok(true),
        Err(error) => Err(error),
    }
}

pub(super) fn event_message(tid: i32) -> io::Result<u64> {
    let mut message: libc::c_ulong = 0;
    ptrace(
        libc::PTRACE_GETEVENTMSG.into(),
        tid,
        0,
        (&mut message as *mut libc::c_ulong) as usize,
    )?;
    Ok(message)
}

pub(super) fn stop_disappeared(tid: i32, error: &io::Error) -> bool {
    if error.raw_os_error() != Some(libc::ESRCH) && error.kind() != io::ErrorKind::NotFound {
        return false;
    }
    // /proc entries can disappear during a concurrent task exit. GETEVENTMSG
    // checks tracer ownership and stopped state without reading target memory;
    // its message value is irrelevant here. Missing metadata while the task
    // remains stopped is still an error, not evidence that it has exited.
    // Probe ESRCH too: a creator stop can involve metadata for a different
    // task, so that errno alone does not identify which task disappeared.
    event_message(tid).is_err_and(|probe| probe.raw_os_error() == Some(libc::ESRCH))
}

pub(super) fn syscall(tid: i32) -> io::Result<SyscallStop> {
    // Linux's fixed x86_64 UAPI layout (linux/ptrace.h): a 24-byte header
    // followed by up to 64 bytes of union data. Decode only checked prefixes,
    // without depending on glibc-specific declarations or reading a Rust union.
    const GET_SYSCALL_INFO: libc::c_long = 0x420e;
    let mut info = [0_u8; 88];
    let length = ptrace(
        GET_SYSCALL_INFO,
        tid,
        info.len(),
        info.as_mut_ptr() as usize,
    )?;
    if length < 24 || u32::from_ne_bytes(info[4..8].try_into().unwrap()) != 0xc000_003e {
        return Err(io::Error::other(
            "command capture requires Linux x86_64 syscall observations (kernel 5.3 or newer)",
        ));
    }
    match info[0] {
        1 if length >= 80 => {
            let number = u64::from_ne_bytes(info[24..32].try_into().unwrap());
            if number & 0x4000_0000 != 0 {
                return Err(io::Error::other(
                    "x32 commands are not supported by this collector",
                ));
            }
            let mut arguments = [0_u64; 6];
            for (argument, bytes) in arguments.iter_mut().zip(info[32..80].as_chunks::<8>().0) {
                *argument = u64::from_ne_bytes(*bytes);
            }
            Ok(SyscallStop::Entry { number, arguments })
        }
        2 if length >= 33 => Ok(SyscallStop::Exit {
            result: i64::from_ne_bytes(info[24..32].try_into().unwrap()),
        }),
        0 => Ok(SyscallStop::Other),
        _ => Err(io::Error::other(
            "incomplete or unsupported syscall-stop metadata",
        )),
    }
}

pub(super) fn wait(tid: i32) -> io::Result<Option<i32>> {
    let mut status = 0;
    // SAFETY: status points to a valid writable integer; tid is a tracked task.
    let result = unsafe { libc::waitpid(tid, &mut status, libc::__WALL | libc::WNOHANG) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((result != 0).then_some(status))
}

/// Called only by the dedicated capture thread, which starts no unrelated
/// children. __WNOTHREAD excludes children owned by the caller's other threads.
pub(super) fn wait_owned() -> io::Result<Option<(i32, i32)>> {
    let mut status = 0;
    // SAFETY: the output is a valid integer; the thread ownership flag confines
    // this wait to the capture worker's command tree and ptrace children.
    let tid = unsafe {
        libc::waitpid(
            -1,
            &mut status,
            libc::__WALL | libc::__WNOTHREAD | libc::WNOHANG,
        )
    };
    if tid < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((tid != 0).then_some((tid, status)))
}

/// Kill by a stable kernel handle rather than a potentially obsolete TID.
pub(super) fn kill_process(process: &OwnedFd) {
    // SAFETY: the handle was created by pidfd_open for an owned command. The
    // kernel retains its identity across exit, exec and numeric PID reuse.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            process.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0_u32,
        );
    }
}

/// Used only for a child stop returned by this worker's waitpid. ptrace itself
/// verifies ownership, so an obsolete TID cannot signal an unrelated process.
pub(super) fn kill_stopped(tid: i32) {
    let _ = ptrace(libc::PTRACE_KILL.into(), tid, 0, 0);
}

// Linux 6.9+: pidfd_open's thread flag shares the UAPI value of O_EXCL.
pub(super) const PIDFD_THREAD: u32 = libc::O_EXCL as u32;

pub(super) fn open_process(pid: u32) -> io::Result<OwnedFd> {
    open_task(pid, 0)
}

pub(super) fn open_task(tid: u32, flags: u32) -> io::Result<OwnedFd> {
    // SAFETY: the syscall takes scalar arguments and validates its flags.
    let process = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, flags) };
    if process < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful syscall allocated a new owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(process as i32) })
}

/// Duplicate only a descriptor belonging to a command-owned process. Callers
/// use the returned handle exclusively for stat/socket metadata, never I/O.
pub(super) fn duplicate_fd(tid: i32, pid: u32, descriptor: i32) -> io::Result<OwnedFd> {
    let flags = if tid as u32 == pid { 0 } else { PIDFD_THREAD };
    let process = match open_task(tid as u32, flags) {
        // Older kernels reject the thread flag. Their leader-based fallback
        // is checked against the stopped thread's actual descriptor metadata.
        Err(error) if flags != 0 && error.raw_os_error() == Some(libc::EINVAL) => {
            open_process(pid)?
        }
        result => result?,
    };
    // SAFETY: both descriptors are kernel-validated. No target state is changed.
    let copied = unsafe {
        libc::syscall(
            libc::SYS_pidfd_getfd,
            process.as_raw_fd(),
            descriptor,
            0_u32,
        )
    };
    if copied < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this is another newly allocated descriptor with CLOEXEC set.
    Ok(unsafe { OwnedFd::from_raw_fd(copied as i32) })
}

/// Read at most one bounded metadata field. Callers must never pass addresses
/// of file contents, network payloads, argv, or environment buffers.
pub(super) fn metadata(tid: i32, address: u64, length: usize) -> io::Result<Vec<u8>> {
    if length > 4096 {
        return Err(io::Error::other("metadata field exceeds 4096 bytes"));
    }
    let mut result = Vec::with_capacity(length);
    let word_bytes = size_of::<libc::c_long>();
    while result.len() < length {
        let position = address
            .checked_add(result.len() as u64)
            .ok_or_else(|| io::Error::other("metadata address overflow"))?;
        let skip = (position % word_bytes as u64) as usize;
        let aligned = position - skip as u64;
        // PEEKDATA reads a full machine word. Align it within the containing
        // page so a short field at the page's end does not touch the next page.
        // SAFETY: ptrace validates the remote address. Resetting this thread's
        // errno distinguishes a legitimate all-ones word from a syscall error.
        let word = unsafe {
            *libc::__errno_location() = 0;
            let word = libc::ptrace(
                libc::PTRACE_PEEKDATA,
                tid,
                aligned as *mut libc::c_void,
                std::ptr::null_mut::<libc::c_void>(),
            );
            if word == -1 && *libc::__errno_location() != 0 {
                return Err(io::Error::last_os_error());
            }
            word
        };
        let bytes = word.to_ne_bytes();
        let amount = (word_bytes - skip).min(length - result.len());
        result.extend_from_slice(&bytes[skip..skip + amount]);
    }
    Ok(result)
}

pub(super) fn path(tid: i32, address: u64) -> io::Result<String> {
    let mut bytes = Vec::new();
    let word_bytes = size_of::<libc::c_long>();
    while bytes.len() < 4096 {
        let position = address
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("path address overflow"))?;
        let amount = (word_bytes - (position % word_bytes as u64) as usize).min(4096 - bytes.len());
        let word = metadata(tid, position, amount)?;
        if let Some(end) = word.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&word[..end]);
            return String::from_utf8(bytes).map_err(|_| io::Error::other("non-UTF8 file path"));
        }
        bytes.extend(word);
    }
    Err(io::Error::other("unterminated or truncated file path"))
}

fn ptrace(
    request: libc::c_long,
    tid: i32,
    address: usize,
    data: usize,
) -> io::Result<libc::c_long> {
    // SAFETY: callers supply valid buffers for output requests and kernel-sized
    // integer arguments otherwise. Kernel checks the traced task's state.
    let result = unsafe {
        libc::ptrace(
            request as _,
            tid,
            address as *mut libc::c_void,
            data as *mut libc::c_void,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[test]
    fn command_dies_if_its_tracing_thread_exits_before_setting_exitkill() {
        let (ready_tx, ready_rx) = mpsc::channel();
        let (exit_tx, exit_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut command = Command::new("/bin/sleep");
            command.arg("10").stdin(Stdio::null());
            let parent = std::process::id();
            // SAFETY: the child hook only calls the syscall-only launch guard.
            unsafe { command.pre_exec(move || trace_me(parent)) };
            let child = command.spawn().unwrap();
            let tid = child.id() as i32;
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if let Some(status) = wait(tid).unwrap() {
                    assert!(libc::WIFSTOPPED(status));
                    break;
                }
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            }
            ready_tx.send(child).unwrap();
            exit_rx.recv().unwrap();
            // Deliberately omit PTRACE_SETOPTIONS, reproducing the interval
            // between the initial exec stop and arming PTRACE_O_EXITKILL.
        });
        let mut child = ready_rx.recv().unwrap();
        let process = open_process(child.id()).unwrap();
        exit_tx.send(()).unwrap();
        worker.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut terminated = false;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                // Clean up by its original kernel identity even when the
                // regression is present, before failing the test.
                kill_process(&process);
                terminated = true;
            }
            assert!(Instant::now() < deadline + Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(1));
        };
        assert!(
            !terminated,
            "command survived its tracing thread at startup"
        );
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }
}
