//! Where a party takes its media: the address its descriptions state in place
//! of the one its own text holds.

use std::net::{IpAddr, SocketAddr};

/// `own` stating `at`: its `o=` and `c=` lines at that IP address, its first
/// `m=` line at that port. Every other line stays.
pub(super) fn applied(own: &str, at: SocketAddr) -> String {
    let network = match at.ip() {
        IpAddr::V4(ip) => format!("IN IP4 {ip}"),
        IpAddr::V6(ip) => format!("IN IP6 {ip}"),
    };
    let mut out = String::with_capacity(own.len() + 32);
    let mut first = true;
    for line in own.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        let end = &line[bare.len()..];
        let stated = match bare.split_once('=') {
            Some(("o", value)) => {
                let identity: Vec<&str> = value.splitn(4, ' ').take(3).collect();
                Some(format!("o={} {network}", identity.join(" ")))
            }
            Some(("c", _)) => Some(format!("c={network}")),
            Some(("m", value)) if std::mem::take(&mut first) => ported(value, at.port()),
            _ => None,
        };
        out.push_str(stated.as_deref().unwrap_or(bare));
        out.push_str(end);
    }
    out
}

/// The `m=` line of `value` at `port`; `None` where it holds no port.
fn ported(value: &str, port: u16) -> Option<String> {
    let mut fields = value.splitn(3, ' ');
    let (media, _, rest) = (fields.next()?, fields.next()?, fields.next()?);
    Some(format!("m={media} {port} {rest}"))
}
