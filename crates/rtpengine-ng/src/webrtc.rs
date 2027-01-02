//! What a session of one WebRTC side and one plain RTP side adds to the
//! protocol: the keys of a request by the side it goes to, the descriptions of
//! the WebRTC side's party, and what a reply grants that side.
//!
//! The relay (rtpengine 26.3.1.5) serves such a session in this order alone,
//! the WebRTC side in either place:
//!
//! 1. an `offer` of each side's placeholder, the caller's first, then the
//!    callee's. Opened by an `offer` and an `answer`, the WebRTC side's port
//!    and ICE identity change once its party is stated;
//! 2. each party by an `answer`, in any order. A WebRTC party's certificate is
//!    checked against the fingerprint the relay holds when the handshake comes:
//!    one that comes before the party is stated fails for good;
//! 3. an ICE restart of the party, or another party in its place, by an
//!    `offer` from its side (new credentials in an `answer` are not taken),
//!    then an `answer` that states the plain side again, whose reply holds the
//!    new credentials of the relay.
//!
//! The party's `tls-id` is stated to the relay in each of its descriptions, one
//! value for as long as its DTLS association lasts: the relay begins another
//! association where the value is new, and at an ICE restart where there is none.
//! The `tls-id` the relay writes changes with the first statement of a party.

use std::net::SocketAddr;

use sip_message::sdp_webrtc::{
    read_stream, Candidate, DtlsRole, Fingerprint, IceCredentials, Setup,
};
use sip_message::SdpDirection;
use zeroize::Zeroizing;

use crate::bencode::Dict;
use crate::description::{listing_dynamic, Direction, PAYLOAD_TYPES, PLACEHOLDER_PORT};
use crate::reply::{granted_port, ReplyError};
use crate::Request;

/// The two kinds of side of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// ICE, DTLS-SRTP, RTCP multiplexed.
    Webrtc,
    /// RTP in the clear, RTCP on a port of its own.
    Plain,
}

/// The profile of a WebRTC side (RFC 8834 §4.2).
pub const PROFILE: &str = "UDP/TLS/RTP/SAVPF";

impl Request {
    /// This `offer` or `answer` of a session with a WebRTC side, the side it
    /// goes to being a `toward`.
    pub fn facing(self, toward: Kind) -> Self {
        let (profile, ice, multiplexed): (_, _, &[&str]) = match toward {
            Kind::Webrtc => (PROFILE, "force", &["offer", "require"]),
            Kind::Plain => ("RTP/AVP", "remove", &["demux"]),
        };
        self.text("transport protocol", profile)
            .texts("ICE", &[ice])
            .text("DTLS", "passive")
            .texts("SDES", &["off"])
            .texts("rtcp-mux", multiplexed)
    }
}

/// A WebRTC party as the relay is told of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Party<'a> {
    pub ice: &'a IceCredentials,
    pub role: DtlsRole,
    pub fingerprint: &'a Fingerprint,
    /// The identity of its DTLS association.
    pub tls_id: &'a str,
    pub direction: Direction,
}

/// The description of `party`, its candidates never stated: the relay learns
/// its address from its checks. `in_offer`, every dynamic payload number is
/// listed, which the relay takes from an `offer` alone.
pub fn of_party(party: &Party<'_>, in_offer: bool) -> Zeroizing<String> {
    let Party { ice, role, fingerprint, tls_id, direction } = *party;
    let types = if in_offer { listing_dynamic() } else { PAYLOAD_TYPES.to_owned() };
    let fingerprint = fingerprint.to_string();
    let side = (ice.ufrag(), ice.pwd(), role.setup(), fingerprint.as_str());
    written(&types, side, Some(tls_id), direction)
}

/// The description of a WebRTC side with no party yet: made-up credentials, a
/// fingerprint no certificate has.
pub fn of_nobody() -> Zeroizing<String> {
    let fingerprint = format!("sha-256 {}", ["00"; 32].join(":"));
    let side = ("none", "nonenonenonenonenonenone", Setup::ActPass, fingerprint.as_str());
    written(&listing_dynamic(), side, None, Direction::SendRecv)
}

/// Written at once, so that no copy of the password is left as it grows.
fn written(
    types: &str,
    (ufrag, pwd, setup, fingerprint): (&str, &str, Setup, &str),
    tls_id: Option<&str>,
    direction: Direction,
) -> Zeroizing<String> {
    let tls_id = tls_id.map(|tls_id| format!("a=tls-id:{tls_id}\r\n")).unwrap_or_default();
    let (setup, direction) = (setup.token(), direction.attribute());
    Zeroizing::new(
        [
            "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n",
            &format!("m=audio {PLACEHOLDER_PORT} {PROFILE} {types}\r\na=rtcp-mux\r\n"),
            &format!("a=ice-ufrag:{ufrag}\r\na=ice-pwd:"),
            pwd,
            "\r\na=ice-options:trickle\r\n",
            &format!("a=fingerprint:{fingerprint}\r\na=setup:{setup}\r\n{tls_id}a={direction}\r\n"),
        ]
        .concat(),
    )
}

/// The direction `stated` as the relay is told it.
pub fn flowing(stated: SdpDirection) -> Direction {
    match stated {
        SdpDirection::SendRecv => Direction::SendRecv,
        SdpDirection::SendOnly => Direction::SendOnly,
        SdpDirection::RecvOnly => Direction::RecvOnly,
        SdpDirection::Inactive => Direction::Inactive,
    }
}

/// What the relay grants a WebRTC side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    /// Its candidate at the port the stream is described at.
    pub at: SocketAddr,
    pub ice: IceCredentials,
    pub candidates: Vec<Candidate>,
    pub fingerprint: Fingerprint,
    pub setup: Setup,
    pub tls_id: String,
}

/// What the description of `body`'s `sdp` grants a WebRTC side; RTCP is
/// multiplexed there, or it does not read.
pub fn granted(body: &Dict<'_>) -> Result<Granted, ReplyError> {
    let port = granted_port(body)?;
    let sdp = body.get("sdp").ok_or(ReplyError::Missing("sdp"))?;
    let sdp = sdp.as_bytes().ok_or(ReplyError::Malformed("sdp"))?;
    let stream = read_stream(sdp).map_err(ReplyError::Webrtc)?;
    let at = stream.candidates.iter().map(|one| one.at).find(|at| at.port() == port);
    Ok(Granted {
        at: at.ok_or(ReplyError::NoCandidate)?,
        ice: stream.ice,
        candidates: stream.candidates,
        fingerprint: stream.fingerprint,
        setup: stream.setup,
        tls_id: stream.tls_id.ok_or(ReplyError::Missing("tls-id"))?,
    })
}
