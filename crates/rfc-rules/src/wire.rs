//! The wire model every rule reads: one observed message stream, the
//! observation that bounds it, and nothing adapter-specific.
//!
//! A [`WireView`] is ONE vantage's stream in capture order — a capture leg
//! (both peers' traffic across its hops) or a live bind's sent+received
//! events. A rule reasons per ENDPOINT within it, never per stream as a
//! whole: a message with `dst == E` is one E took, a message with `src == E`
//! is one E emitted, and the order of those facts is the evidence.
//!
//! **Repeats are marked, not removed.** A message flagged [`Msg::repeat`] does
//! not open an obligation (retransmitting until answered is required
//! behaviour), but it can MEET one: an ACK that is a repeat is still an ACK on
//! the wire. Each rule states which reading it applies. Each adapter marks at
//! its own vantage (ADR-0072): the capture's mark is bounded by a 32 s
//! envelope, so a re-emission past it arrives unmarked and opens its own
//! obligation; the live mark is the absorption seam's byte test and has no
//! time bound.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use crate::rules::Readings;

/// `ip:port`, plus an optional `#label` for a logical endpoint sharing a
/// socket. Compared as an opaque token; [`endpoint_addr`] is the one read
/// inside it.
pub type Endpoint = String;

/// The socket address an [`Endpoint`] names, its `#label` left off — the read
/// for a rule that must know whether a URI a message carries names the
/// endpoint that emitted it. `None` where the token is not an `ip:port`.
pub fn endpoint_addr(endpoint: &str) -> Option<SocketAddr> {
    endpoint.split('#').next()?.parse().ok()
}

/// What kind of SIP message crossed, with the half of the start line a rule
/// keys on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Request { method: String },
    Response { status: u16 },
}

/// One observed message, reduced to the facts every obligation rule keys on.
/// Header reads beyond these go through [`Msg::head`] and `sip_message`
/// accessors — a rule never parses wire syntax itself.
#[derive(Debug, Clone)]
pub struct Msg {
    /// Observation timestamp, microseconds (capture clock or harness clock).
    pub at_us: u64,
    pub src: Endpoint,
    pub dst: Endpoint,
    /// The capture hop the message crossed (0 where the vantage has one wire).
    pub hop: usize,
    /// A repeat of an earlier sighting, as the adapter marks it at its vantage
    /// (ADR-0072). Capture: `repeat_of`, the same bytes between the same ends
    /// within 32 s of the earliest copy, a 100 Trying and a reliable 1xx
    /// included. Live: the §17.2 tables (arrivals stamped at recording, sends
    /// at projection), any bytes the bind noted under the transaction key,
    /// an arrival's mark kept only where the view holds its chain's first
    /// copy; no time bound, never on a 1xx. A copy left unmarked is fresh.
    pub repeat: bool,
    pub kind: Kind,
    /// The call this message belongs to (RFC 3261 §8.1.1.4). A view can carry
    /// MANY calls — a live bind serves every dialog on its socket — so a rule
    /// keying a transaction needs this alongside the CSeq number, which is only
    /// unique within one call.
    pub call_id: String,
    /// CSeq sequence number and method — present on every readable message.
    pub cseq: u32,
    pub cseq_method: String,
    /// The top-Via branch, when the vantage carried it (RFC 3261 §17 names a
    /// transaction by it). `None` where the message had none or the vantage
    /// does not record one: a rule that needs it states nothing it cannot pair
    /// — an `Undecidable` occasion or none at all — never a guess.
    pub via_branch: Option<String>,
    pub from_tag: Option<String>,
    pub to_tag: Option<String>,
    /// The header block as bytes, for rule-specific reads (`RSeq`, `RAck`,
    /// `100rel` offers) via `sip_message::sniff`. `None` where even the head
    /// is unreadable — such a message can key nothing.
    pub head: Option<Vec<u8>>,
    /// The BODY bytes, for a rule that reads what a message CARRIED (the SDP
    /// offer/answer family). `None` where the vantage did not carry them — a
    /// rule needing a body fact from a body-less vantage returns `Undecidable`,
    /// never a guess. `Some(&[])` is the opposite fact: the message
    /// demonstrably carried no body.
    pub body: Option<Vec<u8>>,
    /// The strict reading of RFC 3261 refuses this message: a request a stack
    /// answers 400 or drops at ingress. It owes no other final, so a rule that
    /// dictates which final a request is owed opens no occasion on it.
    pub refused: bool,
}

impl Msg {
    pub fn is_request(&self, method: &str) -> bool {
        matches!(&self.kind, Kind::Request { method: m } if m.eq_ignore_ascii_case(method))
    }

    /// The response status, or `None` on a request.
    pub fn status(&self) -> Option<u16> {
        match &self.kind {
            Kind::Response { status } => Some(*status),
            Kind::Request { .. } => None,
        }
    }

    /// The session description this message DECLARED it carried, as
    /// [`sip_message::head_sdp_range`] reads it: the body under
    /// `application/sdp` disposed as a session's, the SDP part of a
    /// `multipart/…` body (RFC 5621 §3.1), `None` where the head or body is
    /// unreadable, empty, or holds none.
    pub fn sdp(&self) -> Option<&[u8]> {
        let body = self.body.as_deref()?;
        body.get(sip_message::head_sdp_range(self.head.as_deref()?, body)?)
    }

    /// Whether this message carried a session description ([`Self::sdp`]):
    /// a body framing none, or of another type, carried none. `None` where the
    /// vantage did not record the body, so the rule asking decides nothing.
    pub fn carries_description(&self) -> Option<bool> {
        self.body.as_ref().map(|_| self.sdp().is_some())
    }
}

/// How long the OBSERVATION ran, and whether its end is the end of evidence.
///
/// A rule whose offence is an absence needs this: an absence is only chargeable
/// while something was still watching. The two adapters fill it oppositely —
/// the capture supplies the recording span and keeps the rules' observability
/// windows; the live harness controls shutdown, so it supplies `closed: true`
/// and an absence at end-of-stream decides immediately (windows collapse).
#[derive(Debug, Clone, Default)]
pub struct Observation {
    /// The last timestamp anywhere in the observation (a capture's whole
    /// document, not just this view's stream: a leg can fall silent while the
    /// recording goes on watching every other wire).
    pub last_us: u64,
    /// Per endpoint: the last timestamp the observation carries that
    /// endpoint's own traffic — evidence about the vantage, never a gate.
    pub endpoint_last_us: BTreeMap<Endpoint, u64>,
    /// The stream is the whole world, both ends: the recording began before
    /// the first message crossed, and nothing was left in flight when it
    /// stopped, so absence needs no window. An open one may have joined a call
    /// under way.
    pub closed: bool,
    /// The endpoint whose own socket recorded this stream: a live bind's
    /// view. `None` on a capture, whose tap is no endpoint's socket, and on a
    /// view merged from several binds. Only at that endpoint does the stream
    /// witness what it took and the order it took and sent in; elsewhere a
    /// message seen reaching it may still be in flight or lost.
    pub own_socket: Option<Endpoint>,
}

impl Observation {
    /// Whether this stream was recorded at `endpoint`'s own socket.
    pub fn recorded_at(&self, endpoint: &str) -> bool {
        self.own_socket.as_deref() == Some(endpoint)
    }

    /// The last time the observation carried `endpoint`'s own traffic, or 0
    /// where it never names it.
    pub fn last_seen(&self, endpoint: &str) -> u64 {
        self.endpoint_last_us.get(endpoint).copied().unwrap_or(0)
    }

    /// Whether an absence following `at_us` is decidable: the observation
    /// demonstrably ran `window_us` past it, or it is closed.
    pub fn absence_decidable(&self, at_us: u64, window_us: u64) -> bool {
        self.closed || self.last_us.saturating_sub(at_us) >= window_us
    }
}

/// What a rule is handed: one vantage's stream and the observation around it,
/// with the walks of the stream its rules share, each made once: an adapter
/// hands one view to every rule it runs.
pub struct WireView<'a> {
    /// The stream in observation order. A finding's anchor indexes into it.
    pub msgs: &'a [Msg],
    pub obs: &'a Observation,
    pub(crate) readings: Readings<'a>,
}

impl<'a> WireView<'a> {
    /// The view of `msgs`, observed as `obs` says.
    pub fn new(msgs: &'a [Msg], obs: &'a Observation) -> Self {
        WireView { msgs, obs, readings: Readings::default() }
    }
}

#[cfg(test)]
mod tests {
    use super::{endpoint_addr, Kind, Msg};

    /// A Content-Type folded onto a second line, and one whose slash is set
    /// off by white space, declare the description as the parser reads them
    /// (RFC 3261 §7.3.1, §25.1).
    #[test]
    fn a_folded_or_spaced_content_type_declares_the_description() {
        let sdp = b"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n".to_vec();
        for ct in ["Content-Type:\r\n application/sdp", "Content-Type: application / sdp"] {
            let msg = Msg {
                refused: false,
                at_us: 0,
                src: "a".into(),
                dst: "b".into(),
                hop: 0,
                repeat: false,
                kind: Kind::Request { method: "INVITE".into() },
                call_id: "c".into(),
                cseq: 1,
                cseq_method: "INVITE".into(),
                via_branch: None,
                from_tag: None,
                to_tag: None,
                head: Some(
                    format!("INVITE sip:b SIP/2.0\r\nMax-Forwards: 70\r\n{ct}\r\n\r\n")
                        .into_bytes(),
                ),
                body: Some(sdp.clone()),
            };
            assert_eq!(msg.sdp(), Some(&sdp[..]), "{ct:?}");
        }
    }

    /// The compact `c` spelling declares the body as the full name does (RFC
    /// 3261 §7.3.3).
    #[test]
    fn a_compact_content_type_declares_the_description() {
        let sdp = b"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n".to_vec();
        let msg = |ct: &str| {
            Msg {
                refused: false,
            at_us: 0,
            src: "a".into(),
            dst: "b".into(),
            hop: 0,
            repeat: false,
            kind: Kind::Request { method: "INVITE".into() },
            call_id: "c".into(),
            cseq: 1,
            cseq_method: "INVITE".into(),
            via_branch: None,
            from_tag: None,
            to_tag: None,
            head: Some(
                format!("INVITE sip:b SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\n{ct}: application/sdp\r\n\r\n").into_bytes(),
            ),
            body: Some(sdp.clone()),
        }
        };
        assert!(msg("Content-Type").sdp().is_some());
        assert!(msg("c").sdp().is_some(), "the compact form declares it too");
    }

    #[test]
    fn endpoint_addr_reads_the_socket_address_under_a_label() {
        assert_eq!(endpoint_addr("10.0.0.9:5080").map(|a| a.port()), Some(5080));
        assert_eq!(endpoint_addr("10.0.0.9:5080#proxy"), endpoint_addr("10.0.0.9:5080"));
        assert_eq!(
            endpoint_addr("[::1]:5080").map(|a| a.ip().to_string()),
            Some("::1".to_string())
        );
        assert_eq!(endpoint_addr("proxy.example:5080"), None, "a name is not an address");
    }
}
