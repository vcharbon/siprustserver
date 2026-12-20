//! The loopback datagram preflight a hosted lane runs before it spawns
//! anything, a warning that stops no run: whether every address of this host
//! the run puts SIP on
//! carries a full-size datagram. A path that fragments without reassembling
//! drops the b-leg INVITE with no error on either side, which reads downstream
//! as a SUT that never dialled. A self-probe answers only for paths from this
//! host: with a SUT on another host, no path between the two hosts is proven,
//! in either direction.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use crate::Failure;

/// The datagram size the preflight proves a path carries. A captured INVITE
/// with SDP routinely passes 1500 bytes, so a path that fragments without
/// reassembling swallows the very message the lane exists to deliver.
const PROBE_BYTES: usize = 4096;

/// Fails where an endpoint address the case binds (`endpoints`, id → socket)
/// is none of this host's; warns where one of them, or an address the SUT takes
/// SIP at (`sut_hosts`) that this host holds, does not carry a full-size
/// datagram.
pub fn carries_full_datagrams(
    endpoints: &BTreeMap<String, SocketAddr>,
    sut_hosts: &[IpAddr],
) -> Result<(), Failure> {
    for ip in probed(endpoints, sut_hosts) {
        if let Some(warning) = torn(ip)? {
            eprintln!("warning: {warning}");
        }
    }
    Ok(())
}

/// Every endpoint address the case binds (`endpoints`, id → socket), which
/// this host must hold, and each of `sut_hosts` this host holds.
fn probed(endpoints: &BTreeMap<String, SocketAddr>, sut_hosts: &[IpAddr]) -> BTreeSet<IpAddr> {
    let mut hosts: BTreeSet<IpAddr> = endpoints.values().map(SocketAddr::ip).collect();
    hosts.extend(sut_hosts.iter().copied().filter(|ip| held_here(*ip)));
    hosts
}

/// Whether `ip` is an address of this host: a loopback or unspecified
/// address, or one the route lookup answers from `ip` itself. A bind is no
/// answer: under `ip_nonlocal_bind` a socket binds any address.
fn held_here(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    let any: IpAddr = match ip {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    UdpSocket::bind(SocketAddr::new(any, 0))
        .and_then(|sock| {
            sock.connect(SocketAddr::new(ip, 9))?;
            sock.local_addr()
        })
        .is_ok_and(|source| source.ip() == ip)
}

/// One address probed against ITSELF — the route lookup is per destination,
/// so a self-probe answers for every path from this host INTO that address.
/// What it lost, or nothing; fails where the address cannot be bound.
fn torn(ip: IpAddr) -> Result<Option<String>, Failure> {
    let bind = |what: &str, e: std::io::Error| {
        Failure::Environment(format!("loopback preflight on {ip}: {what}: {e}"))
    };
    let sock = UdpSocket::bind(SocketAddr::new(ip, 0)).map_err(|e| bind("bind", e))?;
    let local = sock.local_addr().map_err(|e| bind("local_addr", e))?;
    sock.set_read_timeout(Some(Duration::from_millis(500))).map_err(|e| bind("timeout", e))?;
    sock.send_to(&vec![b'p'; PROBE_BYTES], local).map_err(|e| bind("send", e))?;
    let mut buf = vec![0u8; PROBE_BYTES * 2];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) if n == PROBE_BYTES => Ok(None),
        Ok((n, _)) => Ok(Some(format!(
            "loopback preflight on {ip}: a {PROBE_BYTES}-byte datagram came back torn at {n} bytes"
        ))),
        Err(_) => Ok(Some(format!(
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
    const REMOTE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const LOCAL_2: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

    fn endpoints(ips: &[IpAddr]) -> BTreeMap<String, SocketAddr> {
        ips.iter().enumerate().map(|(i, ip)| (format!("ep{i}"), SocketAddr::new(*ip, 0))).collect()
    }

    fn set(ips: &[IpAddr]) -> BTreeSet<IpAddr> {
        ips.iter().copied().collect()
    }

    #[test]
    fn loopback_addresses_are_held_and_a_test_net_address_is_not() {
        assert!(held_here(LOCAL));
        assert!(held_here(LOCAL_2));
        assert!(held_here(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!held_here(REMOTE));
    }

    #[test]
    fn a_held_ingress_is_probed_beside_the_endpoints() {
        assert_eq!(probed(&endpoints(&[LOCAL]), &[LOCAL_2]), set(&[LOCAL, LOCAL_2]));
    }

    #[test]
    fn an_ingress_on_another_host_is_not_probed() {
        assert_eq!(probed(&endpoints(&[LOCAL]), &[REMOTE]), set(&[LOCAL]));
        assert!(carries_full_datagrams(&endpoints(&[LOCAL]), &[REMOTE]).is_ok());
    }

    #[test]
    fn of_two_sut_addresses_only_the_held_one_is_probed() {
        assert_eq!(probed(&endpoints(&[LOCAL]), &[REMOTE, LOCAL_2]), set(&[LOCAL, LOCAL_2]));
    }

    #[test]
    fn an_endpoint_this_host_does_not_hold_stays_probed_and_fails() {
        assert_eq!(probed(&endpoints(&[LOCAL, REMOTE]), &[REMOTE]), set(&[LOCAL, REMOTE]));
        match carries_full_datagrams(&endpoints(&[REMOTE]), &[LOCAL]) {
            Err(Failure::Environment(text)) => {
                assert!(text.starts_with(&format!("loopback preflight on {REMOTE}: ")), "{text}")
            }
            other => panic!("expected an environment failure, got {other:?}"),
        }
    }
}
