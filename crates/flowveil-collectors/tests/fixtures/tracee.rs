// Licensed under the Apache License, Version 2.0.
// Harmless subprocess fixture: only caller-provided temporary files and loopback
// endpoints are used by tests. This is not installed with the Flowveil CLI.

use std::io::Write;
use std::net::{TcpStream, UdpSocket};
use std::os::unix::process::CommandExt;

fn transfer(mode: &str, path: &str, endpoint: &str, output: &str) {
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
    if mode == "thread" {
        let args = args.clone();
        std::thread::spawn(move || transfer("fresh", &args[2], &args[3], &args[4]))
            .join()
            .unwrap();
        return;
    }
    transfer(mode, &args[2], &args[3], &args[4]);
}
