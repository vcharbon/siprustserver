//! The media addresses a capture's descriptions state, each with the
//! message that stated it, and the statement of an address in force at an
//! instant.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use sip_message::sdp_stream::{first_audio_stream, StatedStream};
use sip_message::{sniff, Method, SipMessage};

use crate::flow::{FlowLeg, FlowMsg, HopId, LegId};

/// Which end of the dialog seen at its hop authored a description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Author {
    /// The end that sent the initial INVITE seen at the hop.
    Caller,
    /// The other end.
    Callee,
}

/// The first audio stream of one description, as one message of a leg
/// carried it at one hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub leg: LegId,
    /// The message's position in its leg's `msgs`.
    pub msg: usize,
    pub hop: HopId,
    /// The message's aligned capture instant, microseconds since the Unix
    /// epoch.
    pub at_us: u64,
    /// The dialog end whose tag the message carries as its own: a
    /// request's From, a response's To. `None` when its hop shows no
    /// initial INVITE to name the caller, or the message no such tag.
    pub author: Option<Author>,
    pub stream: StatedStream,
}

impl Statement {
    /// The addresses it states: the RTP address and, when it differs, the
    /// RTCP address.
    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        let rtcp = self.stream.rtcp.filter(|rtcp| Some(*rtcp) != self.stream.rtp);
        self.stream.rtp.into_iter().chain(rtcp)
    }
}

/// Every statement of a capture, and the statements of each address in
/// capture-time order.
#[derive(Debug, Clone, Default)]
pub(super) struct Stated {
    statements: Vec<Statement>,
    by_address: BTreeMap<SocketAddr, Vec<usize>>,
}

impl Stated {
    /// The statements the messages of `legs` carry, a SIP retransmission's
    /// copy left out.
    pub(super) fn of(legs: &[FlowLeg]) -> Self {
        let statements: Vec<Statement> =
            legs.iter().enumerate().flat_map(|(leg, flow_leg)| of_leg(leg, flow_leg)).collect();
        let mut by_address: BTreeMap<SocketAddr, Vec<usize>> = BTreeMap::new();
        for (at, statement) in statements.iter().enumerate() {
            for address in statement.addresses() {
                by_address.entry(address).or_default().push(at);
            }
        }
        for ids in by_address.values_mut() {
            ids.sort_by_key(|id| statements.get(*id).map(|s| s.at_us));
        }
        Self { statements, by_address }
    }

    pub(super) fn statements(&self) -> &[Statement] {
        &self.statements
    }

    pub(super) fn get(&self, id: usize) -> Option<&Statement> {
        self.statements.get(id)
    }

    /// Whether a statement names `address`.
    pub(super) fn states(&self, address: SocketAddr) -> bool {
        self.by_address.contains_key(&address)
    }

    /// The statement of `address` in force at `at_us`: the latest made at
    /// or before it, else the earliest after it, a packet the capture saw
    /// before the description that announced it.
    pub(super) fn in_force(&self, address: SocketAddr, at_us: u64) -> Option<usize> {
        let ids = self.by_address.get(&address)?;
        let made_by = |id: &&usize| self.get(**id).is_some_and(|s| s.at_us <= at_us);
        ids.iter().rev().find(made_by).or_else(|| ids.first()).copied()
    }
}

/// The statements of leg `leg`, in its capture order.
fn of_leg(leg: LegId, flow_leg: &FlowLeg) -> impl Iterator<Item = Statement> + '_ {
    let callers = caller_tags(flow_leg);
    flow_leg.msgs.iter().enumerate().filter(|(_, m)| !m.retx).filter_map(move |(msg, m)| {
        let stream = stated(m.raw())?;
        let caller = callers.get(&m.hop).copied();
        let author = caller.zip(own_tag(m)).map(|(caller, own)| author(caller, own));
        Some(Statement { leg, msg, hop: m.hop, at_us: m.ts_us, author, stream })
    })
}

/// The author of a message carrying `own` as its own tag, at a hop whose
/// caller's tag is `caller`.
fn author(caller: &str, own: &str) -> Author {
    if caller == own {
        Author::Caller
    } else {
        Author::Callee
    }
}

/// The first audio stream of `raw`'s session description, when it carries
/// one.
fn stated(raw: &[u8]) -> Option<StatedStream> {
    if !sniff::content_type_is(raw, "application/sdp") {
        return None;
    }
    first_audio_stream(sniff::body(raw)?)
}

/// For each hop of the leg, the From tag of the first INVITE with no To tag
/// seen there: an element that keeps the Call-ID and changes the tags is
/// the caller of the hop it dials.
fn caller_tags(leg: &FlowLeg) -> BTreeMap<HopId, &str> {
    let mut callers = BTreeMap::new();
    for m in &leg.msgs {
        if let SipMessage::Request(r) = &m.parsed {
            if let (Method::Invite, None, Some(tag)) = (r.method(), r.to().tag(), r.from().tag()) {
                callers.entry(m.hop).or_insert(tag);
            }
        }
    }
    callers
}

/// The tag of the dialog end that sent `m`: a request's From tag, a
/// response's To tag.
fn own_tag(m: &FlowMsg) -> Option<&str> {
    match &m.parsed {
        SipMessage::Request(r) => r.from().tag(),
        SipMessage::Response(r) => r.to().tag(),
    }
}
