//! What a call watches on each of its mux endpoints, at the two points every
//! datagram of an endpoint crosses (its send, before simulated loss, and its
//! inbound delivery, after it), and at its retransmit engine's re-sends: SIP
//! round-trip timing, the call's message tally, the call's wire tap, which
//! sees each datagram with the side of the call it crossed, and the call's
//! copy tap, which sees each copy with the fate the loss model gave it. Each
//! of them reads the datagram's one sniff ([`Datagram`]).

use std::net::SocketAddr;
use std::sync::Arc;

use rfc_rules::loss::Fate;
use tokio::time::Instant;

use super::datagram::Datagram;
use super::rtt::{RttSink, RttTracker};
use super::tally::{CallTally, LateRepair};
use sip_message::sniff::Identity;

/// The endpoint of a call a datagram crossed: its caller, or the callee leg
/// bound under this role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side<'a> {
    Caller,
    Leg(&'a str),
}

/// Whether the endpoint sent the datagram or had it delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dir {
    Out,
    In,
}

/// A call's wire tap: every datagram its endpoints send (first transmissions
/// by the call, not the engine's retransmissions) and every datagram delivered
/// to them, duplicates included, with the endpoint's lane and the peer at the
/// other end. An endpoint tells it of a datagram before its copy tap.
pub type WireTap = Arc<dyn Fn(&Lane, SocketAddr, Dir, &Datagram<'_>) + Send + Sync>;

/// One endpoint of a call as its copy tap names it: its side and its lane,
/// the key the call's recording gives it (`ip:port#<label>`, or the bare
/// `ip:port` of an unlabelled bind).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lane {
    /// The callee leg's role; `None` on the caller.
    pub leg: Option<String>,
    pub key: String,
    /// The address the endpoint is bound at.
    pub addr: SocketAddr,
}

impl Lane {
    /// The lane of the endpoint bound at `addr` under `label` (`leg`: its
    /// callee role, `None` for the caller).
    pub fn new(addr: SocketAddr, label: Option<&str>, leg: Option<&str>) -> Self {
        let key = match label {
            Some(label) => format!("{addr}#{label}"),
            None => addr.to_string(),
        };
        Lane { leg: leg.map(str::to_string), key, addr }
    }

    /// The side of the call the lane is.
    pub fn side(&self) -> Side<'_> {
        self.leg.as_deref().map_or(Side::Caller, Side::Leg)
    }
}

/// A call's copy tap: each copy of a datagram its endpoints send or take, with
/// the fate the loss model gave it, and the points where a datagram leaves
/// for the wire and reaches an endpoint. A first send and an engine re-send
/// are each a copy; a network duplicate is not.
pub trait CopyTap: Send + Sync {
    /// The endpoint `lane` sent a copy of `d` to `peer`, as it was handed
    /// over: a first send or an engine re-send. A `Delivered` copy leaves for
    /// the wire at once ([`departed`](Self::departed) is not told), a `Held`
    /// one when its hold ends, a `Lost` one never.
    fn sent(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr, fate: Fate);

    /// A copy of `d` from `peer` to the endpoint `lane`: `Lost` on its way,
    /// or `Delivered` to the endpoint's agent; one its retransmit engine
    /// absorbs is neither. Returns the place the copy took in the tap's
    /// order, where it keeps one: a delivered copy carries it to the agent
    /// ([`sip_net::UdpPacket::place`]).
    fn received(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr, fate: Fate) -> Option<u64>;

    /// `d` left the endpoint `lane` for `peer` later than it was sent: a held
    /// copy as its hold ends, or a network duplicate. A peer's link delivers
    /// an endpoint's departures in their order.
    fn departed(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr);

    /// `d` from `peer` reached the endpoint `lane` past the loss model, before
    /// its retransmit engine reads it: the network's own order of arrival.
    fn arrived(&self, lane: &Lane, d: &Datagram<'_>, peer: SocketAddr);
}

/// One endpoint's taps.
pub(crate) struct Taps {
    rtt: Option<RttTracker>,
    tally: Option<Arc<CallTally>>,
    wire: Option<WireTap>,
    copies: Option<Arc<dyn CopyTap>>,
    lane: Lane,
}

impl Taps {
    /// The taps of the endpoint `lane`; `None` when the call watches nothing.
    pub(crate) fn new(
        rtt: Option<RttSink>,
        tally: Option<Arc<CallTally>>,
        wire: Option<WireTap>,
        copies: Option<Arc<dyn CopyTap>>,
        lane: Lane,
    ) -> Option<Arc<Self>> {
        let watched = [rtt.is_some(), tally.is_some(), wire.is_some(), copies.is_some()];
        if !watched.contains(&true) {
            return None;
        }
        let rtt = rtt.map(RttTracker::new);
        Some(Arc::new(Self { rtt, tally, wire, copies, lane }))
    }

    /// The endpoint sent a copy of `d` to `peer`, which `fate` met
    /// ([`CopyTap::sent`]).
    pub(crate) fn on_sent(&self, d: &Datagram<'_>, peer: SocketAddr, fate: Fate) {
        if let Some(copies) = &self.copies {
            copies.sent(&self.lane, d, peer, fate);
        }
    }

    /// A copy of `d` from `peer` reached the endpoint's agent, or was lost on
    /// its way, at the place returned ([`CopyTap::received`]).
    pub(crate) fn on_received(
        &self,
        d: &Datagram<'_>,
        peer: SocketAddr,
        fate: Fate,
    ) -> Option<u64> {
        self.copies.as_ref()?.received(&self.lane, d, peer, fate)
    }

    /// The datagram `bytes`, sent earlier, left the endpoint for `peer`.
    pub(crate) fn on_departed(&self, bytes: &[u8], peer: SocketAddr) {
        if let Some(copies) = &self.copies {
            copies.departed(&self.lane, &Datagram::sniff(bytes), peer);
        }
    }

    fn leg(&self) -> Option<&str> {
        self.lane.leg.as_deref()
    }

    /// The endpoint sends `d` to `peer`, before the loss model meets it.
    pub(crate) fn on_outbound(&self, d: &Datagram<'_>, peer: SocketAddr, now: Instant) {
        if let Some(rtt) = &self.rtt {
            rtt.on_outbound(d.id(), now);
        }
        if let Some(tally) = &self.tally {
            tally.on_datagram(self.leg(), Dir::Out, d.id(), now);
        }
        if let Some(wire) = &self.wire {
            wire(&self.lane, peer, Dir::Out, d);
        }
    }

    /// `d` from `peer` reached the endpoint past the loss model.
    pub(crate) fn on_inbound(&self, d: &Datagram<'_>, peer: SocketAddr, now: Instant) {
        if let Some(copies) = &self.copies {
            copies.arrived(&self.lane, d, peer);
        }
        if let Some(rtt) = &self.rtt {
            rtt.on_inbound(d.id(), now);
        }
        if let Some(tally) = &self.tally {
            tally.on_datagram(self.leg(), Dir::In, d.id(), now);
        }
        if let Some(wire) = &self.wire {
            wire(&self.lane, peer, Dir::In, d);
        }
    }

    /// The report of a late re-send of `answer`, a final this endpoint sent
    /// (see [`CallTally::late_repair`]).
    pub(crate) fn late_repair(&self, answer: &Identity<'_>) -> Option<LateRepair> {
        self.tally.as_ref()?.late_repair(self.leg(), answer)
    }

    /// Where the re-sends of the datagram `id` this endpoint sends are
    /// counted; `None` when the call tallies nothing.
    pub(crate) fn resend_count(&self, id: &Identity<'_>) -> Option<ResendCount> {
        let tally = self.tally.clone()?;
        Some(ResendCount { key: CallTally::resend_key(self.leg(), id), tally })
    }
}

/// Where the re-sends of one datagram an endpoint sent are counted: the
/// tally key resolved from the datagram's sniff when it was first sent, so a
/// re-send is not sniffed again.
#[derive(Clone)]
pub(crate) struct ResendCount {
    tally: Arc<CallTally>,
    key: u64,
}

impl ResendCount {
    /// One re-send of the datagram.
    pub(crate) fn record(&self) {
        self.tally.on_resend(self.key);
    }
}
