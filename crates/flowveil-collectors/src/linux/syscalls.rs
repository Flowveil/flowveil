// Licensed under the Apache License, Version 2.0.

use super::{
    descriptor::{self, Descriptor},
    process::Process,
    system,
};
use flowveil_events::{EventType, Outcome};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

pub(super) struct Observation {
    pub process: Process,
    pub event_type: EventType,
    pub resource: String,
    pub outcome: Outcome,
    pub attributes: BTreeMap<String, Value>,
}

pub(super) struct Pending {
    process: Process,
    syscall: &'static str,
    kind: Operation,
}

enum Operation {
    Open {
        requested: String,
        flags: u64,
    },
    Io {
        fd: i32,
        descriptor: Descriptor,
        outbound: bool,
        destination: Option<String>,
        original_peer: Option<String>,
    },
    Connect {
        fd: i32,
        descriptor: Option<Descriptor>,
        destination: String,
    },
}

/// Reject an explicitly untraced child before resuming its creation syscall.
/// clone3 uses shared target memory, so this observation is not a sandbox or an
/// atomic policy check against a deliberately racing target.
pub(super) fn check_task_creation(tid: i32, number: u64, args: [u64; 6]) -> io::Result<()> {
    let flags = match number as i64 {
        libc::SYS_clone => args[0],
        libc::SYS_clone3 if args[1] >= 8 => {
            let bytes = system::metadata(tid, args[0], 8)?;
            u64::from_ne_bytes(bytes.try_into().unwrap())
        }
        _ => return Ok(()),
    };
    if flags & libc::CLONE_UNTRACED as u64 != 0 {
        return Err(io::Error::other("unsupported untraced child creation (CLONE_UNTRACED); capture stopped before resuming the syscall"));
    }
    Ok(())
}

pub(super) fn interesting(number: u64) -> bool {
    matches!(
        number as i64,
        libc::SYS_open
            | libc::SYS_openat
            | libc::SYS_openat2
            | libc::SYS_creat
            | libc::SYS_read
            | libc::SYS_write
            | libc::SYS_readv
            | libc::SYS_writev
            | libc::SYS_pread64
            | libc::SYS_pwrite64
            | libc::SYS_preadv
            | libc::SYS_pwritev
            | libc::SYS_preadv2
            | libc::SYS_pwritev2
            | libc::SYS_connect
            | libc::SYS_sendto
            | libc::SYS_sendmsg
            | libc::SYS_recvfrom
            | libc::SYS_recvmsg
    )
}

pub(super) fn begin(
    tid: i32,
    number: u64,
    args: [u64; 6],
    process: Process,
) -> io::Result<Option<Pending>> {
    let number = number as i64;
    let (syscall, kind) = match number {
        libc::SYS_open => (
            "open",
            open(tid, args[0], libc::AT_FDCWD, args[1] as u32 as u64)?,
        ),
        libc::SYS_openat => (
            "openat",
            open(tid, args[1], args[0] as i32, args[2] as u32 as u64)?,
        ),
        libc::SYS_openat2 => {
            let flags = system::metadata(tid, args[2], 8)?;
            (
                "openat2",
                open(
                    tid,
                    args[1],
                    args[0] as i32,
                    u64::from_ne_bytes(flags.try_into().unwrap()),
                )?,
            )
        }
        libc::SYS_creat => (
            "creat",
            open(
                tid,
                args[0],
                libc::AT_FDCWD,
                (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as u64,
            )?,
        ),
        libc::SYS_connect => {
            let Some(destination) = descriptor::destination(tid, args[1], args[2])? else {
                return Ok(None);
            };
            let descriptor = Descriptor::snapshot(tid, process.context.pid, args[0] as i32).ok();
            (
                "connect",
                Operation::Connect {
                    fd: args[0] as i32,
                    descriptor,
                    destination,
                },
            )
        }
        _ => {
            let descriptor = Descriptor::snapshot(tid, process.context.pid, args[0] as i32)?;
            if descriptor.path.is_none() && !descriptor.internet_socket {
                return Ok(None);
            }
            let (syscall, outbound) = match number {
                libc::SYS_read => ("read", false),
                libc::SYS_write => ("write", true),
                libc::SYS_readv => ("readv", false),
                libc::SYS_writev => ("writev", true),
                libc::SYS_pread64 => ("pread64", false),
                libc::SYS_pwrite64 => ("pwrite64", true),
                libc::SYS_preadv => ("preadv", false),
                libc::SYS_pwritev => ("pwritev", true),
                libc::SYS_preadv2 => ("preadv2", false),
                libc::SYS_pwritev2 => ("pwritev2", true),
                libc::SYS_sendto => ("sendto", true),
                libc::SYS_sendmsg => ("sendmsg", true),
                libc::SYS_recvfrom => ("recvfrom", false),
                libc::SYS_recvmsg => ("recvmsg", false),
                _ => return Ok(None),
            };
            let destination = match number {
                libc::SYS_sendto => descriptor::destination(tid, args[4], args[5])?,
                libc::SYS_sendmsg => {
                    // Only msg_name and msg_namelen are read, never msg_iov or its
                    // payload buffers. This layout is specific to Linux x86_64.
                    let header = system::metadata(tid, args[1], 16)?;
                    let address = u64::from_ne_bytes(header[..8].try_into().unwrap());
                    let length = u32::from_ne_bytes(header[8..12].try_into().unwrap());
                    descriptor::destination(tid, address, length.into())?
                }
                _ => None,
            };
            let original_peer = if descriptor.internet_socket {
                descriptor.peer()?
            } else {
                None
            };
            (
                syscall,
                Operation::Io {
                    fd: args[0] as i32,
                    descriptor,
                    outbound,
                    destination,
                    original_peer,
                },
            )
        }
    };
    Ok(Some(Pending {
        process,
        syscall,
        kind,
    }))
}

fn open(tid: i32, address: u64, dirfd: i32, flags: u64) -> io::Result<Operation> {
    let requested = system::path(tid, address)?;
    let requested = if Path::new(&requested).is_absolute() {
        PathBuf::from(requested)
    } else {
        let base = if dirfd == libc::AT_FDCWD {
            format!("/proc/{tid}/cwd")
        } else {
            format!("/proc/{tid}/fd/{dirfd}")
        };
        std::fs::read_link(base)?.join(requested)
    };
    let requested = requested
        .into_os_string()
        .into_string()
        .map_err(|_| io::Error::other("non-UTF8 requested path"))?;
    Ok(Operation::Open { requested, flags })
}

pub(super) fn finish(tid: i32, pending: Pending, result: i64) -> io::Result<Option<Observation>> {
    // Internal restart codes are not final userspace failures. A restarted
    // supported syscall is observed again at its eventual entry/exit boundary.
    if (-516..=-512).contains(&result) {
        return Ok(None);
    }
    let mut attributes = BTreeMap::from([("syscall".into(), json!(pending.syscall))]);
    let outcome = if result < 0 {
        attributes.insert("errno".into(), json!(-result));
        Outcome::Failure
    } else {
        Outcome::Success
    };
    match pending.kind {
        Operation::Open { requested, flags } => {
            attributes.insert("operation".into(), json!("open"));
            attributes.insert("open_flags".into(), json!(flags));
            let access = flags & libc::O_ACCMODE as u64;
            let read_capable = flags & libc::O_PATH as u64 == 0
                && (access == libc::O_RDONLY as u64 || access == libc::O_RDWR as u64);
            attributes.insert("read_capable".into(), json!(read_capable));
            let mut resource = requested;
            if result >= 0 {
                let descriptor =
                    Descriptor::snapshot(tid, pending.process.context.pid, result as i32)?;
                resource = descriptor
                    .path
                    .ok_or_else(|| io::Error::other("opened descriptor has no filesystem path"))?;
                attributes.insert("device".into(), json!(descriptor.device));
                attributes.insert("inode".into(), json!(descriptor.inode));
            }
            Ok(Some(Observation {
                process: pending.process,
                event_type: EventType::FileAccess,
                resource,
                outcome,
                attributes,
            }))
        }
        Operation::Connect {
            fd,
            descriptor,
            destination,
        } => {
            let mut outcome = outcome;
            let mut resource = destination;
            attributes.insert("direction".into(), json!("outbound"));
            attributes.insert("address_basis".into(), json!("syscall_destination"));
            if result == -(libc::EINPROGRESS as i64) || result == -(libc::EALREADY as i64) {
                outcome = Outcome::Attempt;
            }
            if result == 0 {
                let descriptor = descriptor.map(Ok).unwrap_or_else(|| {
                    Descriptor::snapshot(tid, pending.process.context.pid, fd)
                })?;
                if !descriptor.still_matches(tid, fd) {
                    return Err(changed());
                }
                let peer = descriptor.peer()?.ok_or_else(|| {
                    io::Error::other("successful connect has no observable Internet peer")
                })?;
                if peer != resource {
                    // Canonicalization or another thread may have changed it;
                    // do not guess which endpoint this observation represents.
                    return Err(io::Error::other(
                        "connect destination and observed peer differ",
                    ));
                }
                resource = peer;
                attributes.insert("address_basis".into(), json!("socket_peer"));
            }
            Ok(Some(Observation {
                process: pending.process,
                event_type: EventType::NetworkConnect,
                resource,
                outcome,
                attributes,
            }))
        }
        Operation::Io {
            fd,
            descriptor,
            outbound,
            destination,
            original_peer,
        } => {
            if !descriptor.still_matches(tid, fd) {
                return Err(changed());
            }
            if descriptor.internet_socket {
                if result <= 0 {
                    return Ok(None);
                }
                let peer = descriptor.peer()?;
                if original_peer != peer {
                    return Err(changed());
                }
                // Connection-mode sendto/sendmsg can ignore a supplied address.
                // Attribute successful stream I/O to its checked actual peer.
                let destination = if descriptor.connection_mode {
                    None
                } else {
                    destination
                };
                let (resource, basis) = match (destination, peer) {
                    (Some(destination), _) => (destination, "syscall_destination"),
                    (None, Some(peer)) => (peer, "socket_peer"),
                    (None, None) => {
                        return Err(io::Error::other("transfer has no observable peer"))
                    }
                };
                attributes.insert(
                    "direction".into(),
                    json!(if outbound { "outbound" } else { "inbound" }),
                );
                attributes.insert(
                    if outbound {
                        "bytes_sent"
                    } else {
                        "bytes_received"
                    }
                    .into(),
                    json!(result as u64),
                );
                attributes.insert("address_basis".into(), json!(basis));
                attributes.insert("byte_count_basis".into(), json!("syscall_return"));
                return Ok(Some(Observation {
                    process: pending.process,
                    event_type: EventType::NetworkTransfer,
                    resource,
                    outcome,
                    attributes,
                }));
            }
            let Some(resource) = descriptor.path else {
                return Ok(None);
            };
            attributes.insert(
                "operation".into(),
                json!(if outbound { "write" } else { "read" }),
            );
            attributes.insert(
                if outbound {
                    "bytes_written"
                } else {
                    "bytes_read"
                }
                .into(),
                json!(result.max(0) as u64),
            );
            attributes.insert("device".into(), json!(descriptor.device));
            attributes.insert("inode".into(), json!(descriptor.inode));
            Ok(Some(Observation {
                process: pending.process,
                event_type: EventType::FileAccess,
                resource,
                outcome,
                attributes,
            }))
        }
    }
}

fn changed() -> io::Error {
    io::Error::other("descriptor attribution changed during the syscall")
}
