// Licensed under the Apache License, Version 2.0.

use super::system;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

pub(super) struct Descriptor {
    handle: OwnedFd,
    pub inode: u64,
    pub device: u64,
    pub path: Option<String>,
    pub internet_socket: bool,
    pub connection_mode: bool,
}

impl Descriptor {
    pub fn snapshot(tid: i32, pid: u32, descriptor: i32) -> io::Result<Self> {
        let handle = system::duplicate_fd(tid, pid, descriptor)?;
        // SAFETY: stat is an integer-only output structure, and fstat receives a
        // valid owned descriptor. We never read the underlying file or socket.
        let mut stat: libc::stat = unsafe { zeroed() };
        if unsafe { libc::fstat(handle.as_raw_fd(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let path = std::fs::read_link(format!("/proc/{tid}/fd/{descriptor}"))?;
        let path = path
            .into_os_string()
            .into_string()
            .map_err(|_| io::Error::other("non-UTF8 descriptor path"))?;
        let internet_socket = if stat.st_mode & libc::S_IFMT == libc::S_IFSOCK {
            socket_address(&handle, false)?.is_some()
        } else {
            false
        };
        let connection_mode = internet_socket
            && matches!(
                socket_type(&handle)?,
                libc::SOCK_STREAM | libc::SOCK_SEQPACKET
            );
        let result = Self {
            handle,
            inode: stat.st_ino,
            device: stat.st_dev,
            path: path.starts_with('/').then_some(path),
            internet_socket,
            connection_mode,
        };
        if !result.still_matches(tid, descriptor) {
            return Err(io::Error::other(
                "descriptor changed during metadata observation",
            ));
        }
        Ok(result)
    }

    pub fn still_matches(&self, tid: i32, descriptor: i32) -> bool {
        // Older kernels address the thread-group leader; newer ones use a
        // thread pidfd. Check the actual stopped thread in both cases, including
        // private fd-table changes and races with other threads sharing it.
        std::fs::metadata(format!("/proc/{tid}/fd/{descriptor}"))
            .is_ok_and(|current| current.ino() == self.inode && current.dev() == self.device)
    }

    pub fn peer(&self) -> io::Result<Option<String>> {
        socket_address(&self.handle, true)
    }
}

fn socket_type(handle: &OwnedFd) -> io::Result<i32> {
    let mut kind: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the output is an aligned integer of the supplied size. SO_TYPE is
    // read-only metadata and does not consume queued data or pending errors.
    let result = unsafe {
        libc::getsockopt(
            handle.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut kind as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != size_of::<libc::c_int>() {
        return Err(io::Error::other("unexpected socket-type metadata size"));
    }
    Ok(kind)
}

fn socket_address(handle: &OwnedFd, peer: bool) -> io::Result<Option<String>> {
    // SAFETY: storage is aligned for every sockaddr variant. Both syscalls write
    // at most the supplied capacity and report the complete returned length.
    let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
    let mut length = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let result = unsafe {
        let pointer = (&mut storage as *mut libc::sockaddr_storage).cast();
        if peer {
            libc::getpeername(handle.as_raw_fd(), pointer, &mut length)
        } else {
            libc::getsockname(handle.as_raw_fd(), pointer, &mut length)
        }
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOTCONN) {
            return Ok(None);
        }
        return Err(error);
    }
    if length as usize > size_of::<libc::sockaddr_storage>() {
        return Err(io::Error::other("truncated socket address"));
    }
    // SAFETY: only initialized storage bytes inside the reported capacity are
    // borrowed; padding was zeroed before the syscall.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&storage as *const libc::sockaddr_storage).cast::<u8>(),
            length as usize,
        )
    };
    decode_address(bytes)
}

pub(super) fn destination(tid: i32, address: u64, length: u64) -> io::Result<Option<String>> {
    if address == 0 || length < 2 {
        return Ok(None);
    }
    let bytes = system::metadata(tid, address, length.min(128) as usize)?;
    decode_address(&bytes)
}

fn decode_address(bytes: &[u8]) -> io::Result<Option<String>> {
    let family = bytes
        .get(..2)
        .ok_or_else(|| io::Error::other("missing socket address family"))?;
    let family = u16::from_ne_bytes([family[0], family[1]]) as i32;
    if family == libc::AF_INET {
        if bytes.len() < 16 {
            return Err(io::Error::other("truncated IPv4 socket address"));
        }
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let address = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
        return Ok(Some(format!("{address}:{port}")));
    }
    if family == libc::AF_INET6 {
        if bytes.len() < 28 {
            return Err(io::Error::other("truncated IPv6 socket address"));
        }
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let address = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).unwrap());
        let scope = u32::from_ne_bytes(bytes[24..28].try_into().unwrap());
        return Ok(Some(SocketAddrV6::new(address, port, 0, scope).to_string()));
    }
    // Unix-domain and other socket families are outside Internet coverage.
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn obtains_real_socket_peer_without_reading_or_advancing_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let mut stream = TcpStream::connect(peer).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let (mut sender, _) = listener.accept().unwrap();
        sender.write_all(b"payload-must-remain-unread").unwrap();
        drop(sender);
        let descriptor = Descriptor::snapshot(
            std::process::id() as i32,
            std::process::id(),
            stream.as_raw_fd(),
        )
        .unwrap();
        assert!(descriptor.internet_socket);
        assert_eq!(descriptor.peer().unwrap(), Some(peer.to_string()));
        assert!(descriptor.still_matches(std::process::id() as i32, stream.as_raw_fd()));
        let mut payload = Vec::new();
        stream.read_to_end(&mut payload).unwrap();
        assert_eq!(payload, b"payload-must-remain-unread");

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"file-offset-must-not-advance").unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let descriptor = Descriptor::snapshot(
            std::process::id() as i32,
            std::process::id(),
            file.as_raw_fd(),
        )
        .unwrap();
        assert!(descriptor.path.is_some());
        let mut payload = Vec::new();
        file.read_to_end(&mut payload).unwrap();
        assert_eq!(payload, b"file-offset-must-not-advance");
    }

    #[test]
    fn parses_network_byte_order_and_rejects_truncated_addresses() {
        let mut address = [0_u8; 16];
        address[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        address[2..4].copy_from_slice(&443_u16.to_be_bytes());
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(
            decode_address(&address).unwrap().as_deref(),
            Some("127.0.0.1:443")
        );
        assert!(decode_address(&address[..8]).is_err());
        address[..2].copy_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
        assert_eq!(decode_address(&address).unwrap(), None);
    }
}
