//! The claims that keep a picked port to the process that picked it. A claim is
//! a socket in Linux's abstract namespace named after the port: it has the
//! scope of the port (the network namespace), leaves the port itself free to
//! bind, and ends with the process, however it ends. Elsewhere every claim is
//! granted.

use std::io;

/// Whether `port` is claimed by this call, for the life of this process;
/// `false` where a living process, this one included, claimed it before.
/// `Err` where no claim can be made, which says nothing of the port.
#[cfg(target_os = "linux")]
pub(crate) fn claimed(port: u16) -> io::Result<bool> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    use std::sync::{Mutex, PoisonError};

    static CLAIMS: Mutex<Vec<UnixDatagram>> = Mutex::new(Vec::new());

    let name = SocketAddr::from_abstract_name(format!("loopback-ports/{port}"))?;
    match UnixDatagram::bind_addr(&name) {
        Ok(claim) => {
            CLAIMS.lock().unwrap_or_else(PoisonError::into_inner).push(claim);
            Ok(true)
        }
        Err(held) if held.kind() == io::ErrorKind::AddrInUse => Ok(false),
        Err(other) => Err(other),
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn claimed(_port: u16) -> io::Result<bool> {
    Ok(true)
}
