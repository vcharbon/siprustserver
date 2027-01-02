//! The writer of the description a WebRTC endpoint is given of a media
//! relay's side.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use super::read::PROFILE;
use super::{Candidate, DtlsRole, Fingerprint, Format, IceCredentials, Setup, WebrtcStream};
use crate::sdp_connection::address_type;
use crate::sdp_doc::SdpDirection;
use crate::sdp_session::owned_origin;

/// The transport of the relay's side facing the endpoint. Its agent is a full
/// one. Its candidates are stated all, or none where they are to follow: the
/// description then states that they trickle (RFC 8840 §4.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transport {
    /// The default destination (RFC 8839 §4.2.1.2), stated where a candidate is.
    pub at: SocketAddr,
    pub ice: IceCredentials,
    pub candidates: Vec<Candidate>,
    pub fingerprint: Fingerprint,
    /// The `tls-id` of the side's DTLS association, the same for as long as it
    /// lasts (RFC 8842 §5.5).
    pub tls_id: String,
}

/// What a description states beside its role in the exchange.
#[derive(Clone, Copy, Debug)]
pub struct Described<'a> {
    pub transport: &'a Transport,
    pub formats: &'a [Format],
    pub direction: SdpDirection,
    /// The identity of the session the origin line names, the same in each of
    /// its descriptions.
    pub session: u64,
    /// One more in each later description (RFC 3264 §8).
    pub version: u64,
}

/// The default destination of a description with no candidate.
const UNKNOWN: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 9));

/// The offer of `described`, its stream alone in a BUNDLE group under `mid`.
pub fn write_offer(described: &Described<'_>, mid: &str) -> Vec<u8> {
    let tls_id = Some(described.transport.tls_id.as_str());
    write(described, Setup::ActPass, Some(mid), true, tls_id)
}

/// The answer of `described` to `offer`, its author in the DTLS role `role`:
/// the offer's `mid`, in a group where the offer's is (RFC 9143 §7.3.1), and a
/// `tls-id` only where the offer has one (RFC 8842 §5.3).
pub fn write_answer(described: &Described<'_>, offer: &WebrtcStream, role: DtlsRole) -> Vec<u8> {
    let tls_id = offer.tls_id.as_ref().map(|_| described.transport.tls_id.as_str());
    write(described, role.setup(), offer.mid.as_deref(), offer.bundled, tls_id)
}

fn write(
    described: &Described<'_>,
    setup: Setup,
    mid: Option<&str>,
    bundled: bool,
    tls_id: Option<&str>,
) -> Vec<u8> {
    let Described { transport, formats, direction, session, version } = *described;
    let Transport { at, ice, candidates, fingerprint, .. } = transport;
    let ip = at.ip();
    let mut lines = vec![
        "v=0".to_owned(),
        format!("o={}", owned_origin("-", session, version, &ip.to_string())),
        "s=-".to_owned(),
        "t=0 0".to_owned(),
    ];
    lines.extend(mid.filter(|_| bundled).map(|mid| format!("a=group:BUNDLE {mid}")));
    let numbers: Vec<String> = formats.iter().map(|format| format.number.to_string()).collect();
    let numbers = numbers.join(" ");
    let trickled = candidates.is_empty().then(|| "a=ice-options:trickle".to_owned());
    let destination = if trickled.is_some() { UNKNOWN } else { *at };
    lines.push(format!("m=audio {} {PROFILE} {numbers}", destination.port()));
    lines.push(format!("c=IN {} {}", address_type(destination.ip()), destination.ip()));
    lines.extend(mid.map(|mid| format!("a=mid:{mid}")));
    lines.push(format!("a=ice-ufrag:{}", ice.ufrag()));
    lines.push(format!("a=ice-pwd:{}", ice.pwd()));
    lines.extend(trickled);
    lines.extend(candidates.iter().map(|candidate| format!("a={candidate}")));
    lines.push(format!("a=fingerprint:{fingerprint}"));
    lines.push(format!("a=setup:{}", setup.token()));
    lines.extend(tls_id.map(|tls_id| format!("a=tls-id:{tls_id}")));
    lines.push("a=rtcp-mux".to_owned());
    for Format { number, encoding, parameters } in formats {
        lines.extend(encoding.iter().map(|encoding| format!("a=rtpmap:{number} {encoding}")));
        lines.extend(parameters.iter().map(|stated| format!("a=fmtp:{number} {stated}")));
    }
    lines.push(format!("a={}", direction.token()));
    lines.push(String::new());
    lines.join("\r\n").into_bytes()
}
