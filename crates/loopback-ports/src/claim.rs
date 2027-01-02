//! The claims that keep a picked port to the process that picked it. A claim is
//! a socket in Linux's abstract namespace named after the port: it has the
//! scope of the port (the network namespace), leaves the port itself free to
//! bind, and ends with the process, however it ends. Elsewhere every claim is
//! granted.

/// Whether `port` is claimed by this call, for the life of this process;
/// `false` where a living process, this one included, claimed it before.
#[cfg(target_os = "linux")]
pub(crate) fn claimed(port: u16) -> bool {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    use std::sync::{Mutex, PoisonError};

    static CLAIMS: Mutex<Vec<UnixDatagram>> = Mutex::new(Vec::new());

    SocketAddr::from_abstract_name(format!("loopback-ports/{port}"))
        .and_then(|name| UnixDatagram::bind_addr(&name))
        .map(|claim| CLAIMS.lock().unwrap_or_else(PoisonError::into_inner).push(claim))
        .is_ok()
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn claimed(_port: u16) -> bool {
    true
}
