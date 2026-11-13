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

pub(super) fn trace_me() -> io::Result<()> {
    ptrace(libc::PTRACE_TRACEME, 0, 0, 0).map(|_| ())
}

pub(super) fn options(tid: i32) -> io::Result<()> {
    let options = libc::PTRACE_O_TRACESYSGOOD
        | libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEEXEC
        | libc::PTRACE_O_EXITKILL;
    ptrace(libc::PTRACE_SETOPTIONS, tid, 0, options as usize).map(|_| ())
}

pub(super) fn resume(tid: i32, signal: i32) -> io::Result<()> {
    ptrace(libc::PTRACE_SYSCALL, tid, 0, signal as usize).map(|_| ())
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
        libc::PTRACE_GETSIGINFO,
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
        libc::PTRACE_GETEVENTMSG,
        tid,
        0,
        (&mut message as *mut libc::c_ulong) as usize,
    )?;
    Ok(message)
}

pub(super) fn syscall(tid: i32) -> io::Result<SyscallStop> {
    // SAFETY: this kernel ABI structure consists of integers and an integer
    // union; zero is valid for every field. The kernel fills only its reported
    // prefix, and we check its operation before reading the corresponding union.
    let mut info: libc::ptrace_syscall_info = unsafe { zeroed() };
    let length = ptrace(
        libc::PTRACE_GET_SYSCALL_INFO,
        tid,
        size_of::<libc::ptrace_syscall_info>(),
        (&mut info as *mut libc::ptrace_syscall_info) as usize,
    )?;
    if length < 24 || info.arch != 0xc000_003e {
        return Err(io::Error::other(
            "command capture requires Linux x86_64 syscall observations (kernel 5.3 or newer)",
        ));
    }
    match info.op {
        libc::PTRACE_SYSCALL_INFO_ENTRY if length >= 80 => {
            // SAFETY: the checked kernel discriminator and byte count establish
            // that the complete entry member has been written.
            let entry = unsafe { info.u.entry };
            if entry.nr & 0x4000_0000 != 0 {
                return Err(io::Error::other(
                    "x32 commands are not supported by this collector",
                ));
            }
            Ok(SyscallStop::Entry {
                number: entry.nr,
                arguments: entry.args,
            })
        }
        libc::PTRACE_SYSCALL_INFO_EXIT if length >= 33 => {
            // SAFETY: EXIT and its minimum byte count were checked above.
            Ok(SyscallStop::Exit {
                result: unsafe { info.u.exit.sval },
            })
        }
        libc::PTRACE_SYSCALL_INFO_NONE => Ok(SyscallStop::Other),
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
    let _ = ptrace(libc::PTRACE_KILL, tid, 0, 0);
}

pub(super) fn open_process(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: the syscall takes scalar arguments; flags are reserved zero.
    let process = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    if process < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful syscall allocated a new owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(process as i32) })
}

/// Duplicate only a descriptor belonging to a command-owned process. Callers
/// use the returned handle exclusively for stat/socket metadata, never I/O.
pub(super) fn duplicate_fd(pid: u32, descriptor: i32) -> io::Result<OwnedFd> {
    let process = open_process(pid)?;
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
    for offset in (0..length).step_by(size_of::<libc::c_long>()) {
        let address = address
            .checked_add(offset as u64)
            .ok_or_else(|| io::Error::other("metadata address overflow"))?;
        // SAFETY: ptrace validates the remote address. Resetting this thread's
        // errno distinguishes a legitimate all-ones word from a syscall error.
        let word = unsafe {
            *libc::__errno_location() = 0;
            let word = libc::ptrace(
                libc::PTRACE_PEEKDATA,
                tid,
                address as *mut libc::c_void,
                std::ptr::null_mut::<libc::c_void>(),
            );
            if word == -1 && *libc::__errno_location() != 0 {
                return Err(io::Error::last_os_error());
            }
            word
        };
        let bytes = word.to_ne_bytes();
        let amount = bytes.len().min(length - result.len());
        result.extend_from_slice(&bytes[..amount]);
    }
    Ok(result)
}

pub(super) fn path(tid: i32, address: u64) -> io::Result<String> {
    let mut bytes = Vec::new();
    for offset in (0..4096).step_by(size_of::<libc::c_long>()) {
        let position = address
            .checked_add(offset as u64)
            .ok_or_else(|| io::Error::other("path address overflow"))?;
        let word = metadata(tid, position, size_of::<libc::c_long>())?;
        if let Some(end) = word.iter().position(|byte| *byte == 0) {
            bytes.extend_from_slice(&word[..end]);
            return String::from_utf8(bytes).map_err(|_| io::Error::other("non-UTF8 file path"));
        }
        bytes.extend(word);
    }
    Err(io::Error::other("unterminated or truncated file path"))
}

fn ptrace(
    request: libc::c_uint,
    tid: i32,
    address: usize,
    data: usize,
) -> io::Result<libc::c_long> {
    // SAFETY: callers supply valid buffers for output requests and kernel-sized
    // integer arguments otherwise. Kernel checks the traced task's state.
    let result = unsafe {
        libc::ptrace(
            request,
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
