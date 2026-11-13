// Licensed under the Apache License, Version 2.0.
// Harmless subprocess fixture: only caller-provided temporary files and loopback
// endpoints are used by tests. This is not installed with the Flowveil CLI.

use std::io::Write;
use std::net::{TcpStream, UdpSocket};
use std::os::unix::process::CommandExt;

use std::ffi::{c_char, c_int, c_void};

extern "C" {
    fn fork() -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
    fn getpagesize() -> c_int;
    fn mmap(
        address: *mut c_void,
        length: usize,
        protection: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(address: *mut c_void, length: usize) -> c_int;
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn connect(fd: c_int, address: *const c_void, length: u32) -> c_int;
}

struct BoundaryMetadata {
    mapping: *mut c_void,
    page: usize,
    address: *const u8,
}

impl BoundaryMetadata {
    fn new(bytes: &[u8]) -> Self {
        // SAFETY: own a two-page mapping, then unmap its second page. The
        // supplied metadata ends at the final byte of the retained page.
        // PROT_NONE is insufficient: ptrace can read through that protection.
        unsafe {
            let page = getpagesize() as usize;
            assert!(!bytes.is_empty() && bytes.len() < page);
            let mapping = mmap(std::ptr::null_mut(), 2 * page, 3, 0x22, -1, 0);
            assert_ne!(mapping as isize, -1);
            assert_eq!(munmap(mapping.cast::<u8>().add(page).cast(), page), 0);
            let address = mapping.cast::<u8>().add(page - bytes.len());
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), address, bytes.len());
            Self {
                mapping,
                page,
                address,
            }
        }
    }
}

impl Drop for BoundaryMetadata {
    fn drop(&mut self) {
        // SAFETY: only the retained, still-owned first page is unmapped.
        assert_eq!(unsafe { munmap(self.mapping, self.page) }, 0);
    }
}

fn transfer(mode: &str, path: &str, endpoint: &str, output: &str) {
    if mode == "eof_read" {
        use std::io::Read;
        let mut file = std::fs::File::open(path).unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(file.read(&mut [0_u8; 1]).unwrap(), 0);
        TcpStream::connect(endpoint)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        return;
    }
    if matches!(mode, "write_only" | "path_only") {
        use std::ffi::CString;
        use std::os::fd::FromRawFd;
        let path = CString::new(path).unwrap();
        let flags = if mode == "write_only" { 1 } else { 0x200000 };
        // SAFETY: a valid NUL-terminated path with Linux O_WRONLY or O_PATH.
        let fd = unsafe { open(path.as_ptr(), flags) };
        assert!(fd >= 0);
        // SAFETY: the successful open returned a new owned descriptor. Neither
        // mode reads the file; the network bytes below are unrelated constants.
        drop(unsafe { std::fs::File::from_raw_fd(fd) });
        TcpStream::connect(endpoint)
            .unwrap()
            .write_all(b"UNRELATED-NETWORK-DATA")
            .unwrap();
        return;
    }
    if mode == "boundary_path" {
        use std::ffi::CString;
        use std::io::Read;
        use std::os::fd::FromRawFd;
        let mut requested = path.to_owned();
        if (requested.len() + 1) % 8 == 0 {
            requested.insert(0, '/');
        }
        let requested = CString::new(requested).unwrap();
        let metadata = BoundaryMetadata::new(requested.as_bytes_with_nul());
        // SAFETY: the complete NUL-terminated path occupies the owned mapping.
        let fd = unsafe { open(metadata.address.cast(), 0) };
        assert!(fd >= 0);
        // SAFETY: open returned a new owned file descriptor.
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        TcpStream::connect(endpoint)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        return;
    }
    if mode == "boundary_ipv6" {
        use std::net::SocketAddrV6;
        use std::os::fd::FromRawFd;
        let endpoint: SocketAddrV6 = endpoint.parse().unwrap();
        let bytes = std::fs::read(path).unwrap();
        let mut address = [0_u8; 28];
        address[..2].copy_from_slice(&10_u16.to_ne_bytes());
        address[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
        address[8..24].copy_from_slice(&endpoint.ip().octets());
        address[24..].copy_from_slice(&endpoint.scope_id().to_ne_bytes());
        let metadata = BoundaryMetadata::new(&address);
        // SAFETY: scalar Linux socket arguments; connect sees exactly the 28
        // initialized sockaddr bytes before the unmapped page.
        let fd = unsafe { socket(10, 1 | 0x80000, 0) };
        assert!(fd >= 0);
        assert_eq!(unsafe { connect(fd, metadata.address.cast(), 28) }, 0);
        // SAFETY: the successful socket call allocated this owned descriptor.
        unsafe { TcpStream::from_raw_fd(fd) }
            .write_all(&bytes)
            .unwrap();
        return;
    }
    if mode == "stream_destination" {
        use std::ffi::{c_int, c_void};
        use std::os::fd::AsRawFd;
        extern "C" {
            fn sendto(
                fd: c_int,
                buffer: *const c_void,
                length: usize,
                flags: c_int,
                address: *const c_void,
                address_length: u32,
            ) -> isize;
        }
        let stream = TcpStream::connect(endpoint).unwrap();
        let bytes = std::fs::read(path).unwrap();
        let mut address = [0_u8; 16];
        address[..2].copy_from_slice(&2_u16.to_ne_bytes());
        address[2..4].copy_from_slice(&9_u16.to_be_bytes());
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        // SAFETY: both buffers remain valid during this Linux sendto call.
        // On a connected TCP socket the provided address is ignored.
        let written = unsafe {
            sendto(
                stream.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                0,
                address.as_ptr().cast(),
                address.len() as u32,
            )
        };
        assert_eq!(written, bytes.len() as isize);
        return;
    }
    if mode == "udp" {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let bytes = std::fs::read(path).unwrap();
        socket.send_to(&bytes, endpoint).unwrap();
        return;
    }
    if mode == "failed_open" {
        assert!(std::fs::read(path).is_err());
        TcpStream::connect(endpoint).unwrap();
        return;
    }
    if mode == "failed_connect" {
        let _ = std::fs::read(path).unwrap();
        assert!(TcpStream::connect(endpoint).is_err());
        return;
    }
    if mode == "fresh" {
        let bytes = std::fs::read(path).unwrap();
        let mut socket = TcpStream::connect(endpoint).unwrap();
        socket.write_all(&bytes).unwrap();
        return;
    }
    let socket = TcpStream::connect(endpoint).unwrap();
    let mut duplicate = socket.try_clone().unwrap();
    drop(socket);
    let bytes = std::fs::read(path).unwrap();
    duplicate.write_all(&bytes).unwrap();
    drop(duplicate);
    // Reuse a descriptor number for a regular file. These bytes must never be
    // counted as a socket transfer from the earlier connection.
    std::fs::write(output, b"LOCAL-ONLY-FD-REUSE-CONTENT").unwrap();
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let mode = &args[1];
    if mode == "fork_lifecycle" {
        // SAFETY: the single-threaded fixture child only calls _exit. The
        // parent waits for precisely its own returned child PID.
        let child = unsafe { fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe { _exit(0) };
        }
        let mut status = 0;
        assert_eq!(unsafe { waitpid(child, &mut status, 0) }, child);
        assert_eq!(status, 0);
        return;
    }
    if mode == "thread_lifecycle" {
        std::thread::spawn(|| {}).join().unwrap();
        return;
    }
    if mode == "thread_exec" {
        // Keep the leader's and new thread's start ticks distinct so an exec
        // regression cannot hide behind coarse kernel timestamp resolution.
        std::thread::sleep(std::time::Duration::from_millis(30));
        std::thread::spawn(|| {
            let error = std::process::Command::new("/bin/true").exec();
            panic!("exec failed: {error}");
        })
        .join()
        .unwrap();
        return;
    }
    if mode == "thread_exec_busy" {
        use std::sync::{Arc, Barrier};
        let barrier = Arc::new(Barrier::new(13));
        for index in 0..12 {
            let barrier = barrier.clone();
            let input = args[2].clone();
            std::thread::spawn(move || {
                barrier.wait();
                if index == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    let error = std::process::Command::new("/bin/true").exec();
                    panic!("exec failed: {error}");
                }
                for _ in 0..1000 {
                    std::fs::read(&input).unwrap();
                }
            });
        }
        barrier.wait();
        loop {
            std::thread::park();
        }
    }
    if mode == "thread" {
        let args = args.clone();
        std::thread::spawn(move || transfer("fresh", &args[2], &args[3], &args[4]))
            .join()
            .unwrap();
        return;
    }
    transfer(mode, &args[2], &args[3], &args[4]);
}
