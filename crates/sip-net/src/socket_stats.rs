//! What the kernel knows about a socket and the stack cannot count itself: of a
//! bound UDP one its effective buffer sizes and the datagrams it dropped before any
//! `recv_from` saw them, of a TCP one what its peer has not acknowledged.

use std::os::fd::AsFd;

use crate::types::SocketBuffers;

/// The buffer sizes the kernel granted `socket`, as `getsockopt` reports them
/// (Linux doubles the request for its own overhead and clamps it at
/// `net.core.rmem_max` / `wmem_max`).
pub fn socket_buffers(socket: &impl AsFd) -> std::io::Result<SocketBuffers> {
    let socket = socket2::SockRef::from(socket);
    Ok(SocketBuffers { recv: socket.recv_buffer_size()?, send: socket.send_buffer_size()? })
}

/// Whether the kernel granted less than `requested`, given the size it
/// reports back: Linux reports twice the grant, so an unclamped request reads
/// back doubled.
pub fn was_clamped(requested: usize, reported: usize) -> bool {
    let unclamped = if cfg!(target_os = "linux") { requested.saturating_mul(2) } else { requested };
    reported < unclamped
}

/// Datagrams the kernel dropped on `socket` since it was created: a full
/// receive buffer, plus the few checksum and filter drops the kernel charges to
/// the same socket counter (`sk_drops`, the `drops` column of `/proc/net/udp`).
/// The kernel keeps it as a 32-bit counter, so it wraps at 2^32. Always 0 off
/// Linux.
pub fn rx_dropped(socket: &impl AsFd) -> std::io::Result<u64> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        const DROPS: usize = libc::SK_MEMINFO_DROPS as usize;
        // Sized up to the drop slot: the kernel copies at most `len` bytes of
        // its array and reports how many it wrote.
        let mut meminfo = [0u32; DROPS + 1];
        #[expect(clippy::cast_possible_truncation, reason = "a few dozen bytes fit a socklen_t")]
        let mut len = std::mem::size_of_val(&meminfo) as libc::socklen_t;
        // SAFETY: the fd is borrowed live for the call, and the out-pointer and
        // length describe the `u32` array `SO_MEMINFO` fills.
        #[allow(unsafe_code)]
        let rc = unsafe {
            libc::getsockopt(
                socket.as_fd().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MEMINFO,
                meminfo.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (len as usize) < std::mem::size_of_val(&meminfo) {
            return Err(std::io::Error::other("SO_MEMINFO carries no drop count"));
        }
        Ok(u64::from(meminfo[DROPS]))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Ok(0)
    }
}

/// The bytes written on the TCP connection `socket` that its peer's machine has not
/// acknowledged, sent or not; what it was at the loss, once the connection is lost.
/// `None` off Linux.
pub fn unacknowledged(socket: &impl AsFd) -> std::io::Result<Option<usize>> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        let mut waiting: libc::c_int = 0;
        // SAFETY: the fd is borrowed live for the call; `TIOCOUTQ` writes one `c_int`.
        #[allow(unsafe_code)]
        let rc =
            unsafe { libc::ioctl(socket.as_fd().as_raw_fd(), libc::TIOCOUTQ, &raw mut waiting) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(usize::try_from(waiting).ok())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::{unacknowledged, was_clamped};

    /// A 4 MiB request under a 3 MiB `rmem_max` reads back 6 MiB, above the
    /// request, and is still a clamp.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_buffer_reported_below_twice_the_request_was_clamped() {
        const MIB: usize = 1 << 20;
        assert!(!was_clamped(4 * MIB, 8 * MIB));
        assert!(was_clamped(4 * MIB, 6 * MIB));
        assert!(was_clamped(4 * MIB, 416 * 1024));
    }

    /// The peer's machine acknowledges what it has room for, read by its process or not,
    /// and the count survives the end of that process.
    #[cfg(target_os = "linux")]
    #[test]
    fn what_a_full_peer_did_not_acknowledge_is_told_until_it_reads() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let mut near =
            std::net::TcpStream::connect(listener.local_addr().expect("bound")).expect("connects");
        let (mut far, _) = listener.accept().expect("accepts");
        near.write_all(b"taken by the far machine").expect("writes");
        let settled = |near: &std::net::TcpStream, until: fn(usize) -> bool| {
            (0..200).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(5));
                unacknowledged(near).expect("tells").is_some_and(until)
            })
        };
        assert!(settled(&near, |waiting| waiting == 0), "unread, and yet had");

        near.set_nonblocking(true).expect("set");
        let mut written = 24;
        while let Ok(len) = near.write(&[b'x'; 65_536]) {
            written += len;
        }
        assert!(settled(&near, |waiting| waiting > 0));
        let mut read = 0;
        let mut buf = vec![0; 65_536];
        while read < written {
            read += far.read(&mut buf).expect("reads");
        }
        assert!(settled(&near, |waiting| waiting == 0), "read, so had");
    }
}
