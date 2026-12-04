//! The loopback datagram preflight a hosted lane runs before it spawns
//! anything: proof that every address of this host the run puts SIP on
//! carries a full-size datagram. A path that fragments without reassembling
//! drops the b-leg INVITE with no error on either side, which reads downstream
//! as a SUT that never dialled. A SUT on another host is outside its reach.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use crate::Failure;

/// The datagram size the preflight proves a path carries. A captured INVITE
/// with SDP routinely passes 1500 bytes, so a path that fragments without
/// reassembling swallows the very message the lane exists to deliver.
const PROBE_BYTES: usize = 4096;

/// Every endpoint address the case binds (`endpoints`, id → socket), which
/// this host must hold, and the SUT's ingress when this host holds it. An
/// ingress on another host is not probed: no self-probe answers for a path
/// into another machine.
pub fn carries_full_datagrams(
    endpoints: &BTreeMap<String, SocketAddr>,
    sut_ingress: IpAddr,
) -> Result<(), Failure> {
    let hosts: BTreeSet<IpAddr> = endpoints.values().map(SocketAddr::ip).collect();
    for &ip in &hosts {
        let sock = bind(ip).map_err(|e| environment(ip, "bind", e))?;
        carries_full_datagram(ip, sock)?;
    }
    if hosts.contains(&sut_ingress) {
        return Ok(());
    }
    match bind_if_held(sut_ingress)? {
        Some(sock) => carries_full_datagram(sut_ingress, sock),
        None => Ok(()),
    }
}

fn bind(ip: IpAddr) -> std::io::Result<UdpSocket> {
    UdpSocket::bind(SocketAddr::new(ip, 0))
}

/// A socket on `ip`, or `None` when this host does not hold `ip`
/// (`AddrNotAvailable`). Any other bind failure is the preflight's failure.
fn bind_if_held(ip: IpAddr) -> Result<Option<UdpSocket>, Failure> {
    match bind(ip) {
        Ok(sock) => Ok(Some(sock)),
        Err(e) if e.kind() == ErrorKind::AddrNotAvailable => Ok(None),
        Err(e) => Err(environment(ip, "bind", e)),
    }
}

fn environment(ip: IpAddr, what: &str, e: std::io::Error) -> Failure {
    Failure::Environment(format!("loopback preflight on {ip}: {what}: {e}"))
}

/// `sock`, bound on `ip`, probed against ITSELF — the route lookup is per
/// destination, so a self-probe answers for every path INTO that address.
fn carries_full_datagram(ip: IpAddr, sock: UdpSocket) -> Result<(), Failure> {
    let local = sock.local_addr().map_err(|e| environment(ip, "local_addr", e))?;
    sock.set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| environment(ip, "timeout", e))?;
    sock.send_to(&vec![b'p'; PROBE_BYTES], local).map_err(|e| environment(ip, "send", e))?;
    let mut buf = vec![0u8; PROBE_BYTES * 2];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) if n == PROBE_BYTES => Ok(()),
        Ok((n, _)) => Err(Failure::Environment(format!(
            "loopback preflight on {ip}: a {PROBE_BYTES}-byte datagram came back torn at {n} bytes"
        ))),
        Err(_) => Err(Failure::Environment(format!(
            "loopback preflight on {ip}: a {PROBE_BYTES}-byte datagram never arrived — the path \
             fragments without reassembling, so every SIP message over the link MTU is lost \
             silently. Check `ip route get {ip}`: on a WSL mirrored-networking host 127.0.0.1 \
             leaves `lo` for a 1500-MTU device; state another 127/8 address as lane.loopback_host \
             and in the run-spec's endpoint_addresses"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5737 TEST-NET-1: an address no test host holds.
    const REMOTE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    fn endpoints(ips: &[IpAddr]) -> BTreeMap<String, SocketAddr> {
        ips.iter().enumerate().map(|(i, ip)| (format!("ep{i}"), SocketAddr::new(*ip, 0))).collect()
    }

    fn environment_text(result: Result<(), Failure>) -> String {
        match result {
            Err(Failure::Environment(text)) => text,
            other => panic!("expected an environment failure, got {other:?}"),
        }
    }

    #[test]
    fn an_ingress_on_another_host_is_not_probed() {
        assert!(carries_full_datagrams(&endpoints(&[LOCAL]), REMOTE).is_ok());
    }

    #[test]
    fn an_endpoint_this_host_does_not_hold_fails_at_bind() {
        let text = environment_text(carries_full_datagrams(&endpoints(&[REMOTE]), LOCAL));
        assert!(text.starts_with(&format!("loopback preflight on {REMOTE}: bind:")), "{text}");
    }

    #[test]
    fn an_ingress_that_is_also_an_endpoint_stays_required() {
        let text = environment_text(carries_full_datagrams(&endpoints(&[LOCAL, REMOTE]), REMOTE));
        assert!(text.starts_with(&format!("loopback preflight on {REMOTE}: bind:")), "{text}");
    }
}
