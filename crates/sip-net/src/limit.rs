//! How many messages a peer of a connection may send: the operator's to say, by a
//! [`MessageLimit`] asked as each message is read, ahead of every queue.
//!
//! What ends or completes something is never refused, whatever the limit says: a call
//! whose BYE is refused would last. Nor is an emergency call. A limit that finds them
//! too many closes the connection, and the peer comes back at the rate its listener
//! allows.

use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use sip_message::Transport;
use tokio::time::Instant;

use crate::poison;
use crate::stream::{PeerIdentity, PeerName, Rate, Rates, Site};
use crate::traffic::{MessageKind, Traffic};

/// Who sent a message on a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender<'a> {
    /// The peer the listener authenticated.
    Named(&'a PeerIdentity),
    /// Whoever writes from this address, of a listener that authenticates nobody.
    At(SocketAddr),
}

impl<'a> Sender<'a> {
    pub fn name(self) -> Option<&'a PeerName> {
        match self {
            Sender::Named(peer) => Some(&peer.name),
            Sender::At(_) => None,
        }
    }

    /// Where it writes from.
    pub fn address(self) -> SocketAddr {
        match self {
            Sender::Named(peer) => peer.ends.peer,
            Sender::At(address) => address,
        }
    }
}

/// A message of a peer, as it is read from its connection.
#[derive(Debug, Clone, Copy)]
pub struct PeerMessage<'a> {
    pub sender: Sender<'a>,
    pub transport: Transport,
    pub kind: MessageKind,
    /// Its bytes.
    pub len: usize,
    /// Whether it is an INVITE outside any dialog.
    pub opens_a_call: bool,
    /// Whether that is an emergency call.
    pub is_emergency: bool,
}

/// What a [`MessageLimit`] says of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitVerdict {
    Pass,
    /// It is answered that this side is busy.
    Refuse,
    /// Its connection ends, nothing answered.
    Close,
}

/// How many messages each peer may send. It is asked for each one, one call after
/// the other for one connection and at once for several: it must be quick and must
/// not block. One that panics passes the message.
pub trait MessageLimit: Send + Sync {
    fn judge(&self, message: &PeerMessage<'_>) -> LimitVerdict;
}

/// What came of a message its limit did not simply pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Over {
    Refused,
    /// To be refused, and passed for what it is.
    Spared,
    Closed,
    /// The limit failed: the message passed.
    Fault,
}

impl Over {
    /// Each one, in counter order.
    pub const ALL: [Over; 4] = [Over::Refused, Over::Spared, Over::Closed, Over::Fault];

    /// The metric-label spelling.
    pub const fn label(self) -> &'static str {
        match self {
            Over::Refused => "refused",
            Over::Spared => "spared",
            Over::Closed => "closed",
            Over::Fault => "fault",
        }
    }
}

/// Whether `message` may be refused: a request that asks for something new.
fn may_be_refused(message: &PeerMessage<'_>) -> bool {
    const NEVER: [&str; 4] = ["ACK", "BYE", "CANCEL", "PRACK"];
    !message.is_emergency && message.kind.is_request() && !NEVER.contains(&message.kind.label())
}

/// What `limit` makes of `message`, counted in `traffic` unless it passes.
pub fn judge(
    limit: &dyn MessageLimit,
    message: &PeerMessage<'_>,
    traffic: &Traffic,
) -> LimitVerdict {
    let (over, verdict) = match catch_unwind(AssertUnwindSafe(|| limit.judge(message))) {
        Ok(LimitVerdict::Pass) => return LimitVerdict::Pass,
        Ok(LimitVerdict::Close) => (Over::Closed, LimitVerdict::Close),
        Ok(LimitVerdict::Refuse) if may_be_refused(message) => {
            (Over::Refused, LimitVerdict::Refuse)
        }
        Ok(LimitVerdict::Refuse) => (Over::Spared, LimitVerdict::Pass),
        Err(_) => (Over::Fault, LimitVerdict::Pass),
    };
    traffic.of(message.sender.name()).limited(over, message.kind);
    verdict
}

/// Whose rates a message spends: a peer's by its name, wherever it writes from, else
/// those of its IP address (IPv6: its /64), which the boxes behind a NAT share.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Payer {
    Named(PeerName),
    At(Site),
}

impl From<Sender<'_>> for Payer {
    fn from(sender: Sender<'_>) -> Self {
        match sender {
            Sender::Named(peer) => Payer::Named(peer.name.clone()),
            Sender::At(address) => Payer::At(Site::of(address.ip())),
        }
    }
}

/// The same rates for each peer: of the calls it opens, and of all its messages. A peer
/// nobody authenticated is its IP address.
#[derive(Debug)]
pub struct PeerRates {
    spent: Mutex<Spent>,
}

#[derive(Debug)]
struct Spent {
    calls: Rates<Payer>,
    messages: Rates<Payer>,
    before_close: Option<Rates<Payer>>,
}

impl PeerRates {
    /// Past `calls` a new call is refused, and past `messages` whatever may be. What
    /// is refused spends nothing. `None` for a rate that lets nothing through.
    pub fn new(calls: Rate, messages: Rate) -> Option<Self> {
        if calls.is_none() || messages.is_none() {
            return None;
        }
        let (calls, messages) = (Rates::new(calls), Rates::new(messages));
        Some(Self { spent: Mutex::new(Spent { calls, messages, before_close: None }) })
    }

    /// Past `messages` the connection ends, whatever the message: the bound of what is
    /// never refused. It counts all the connections of the peer, so the boxes that share
    /// its name share it. `None` as [`new`](Self::new) has it.
    pub fn closing_past(self, messages: Rate) -> Option<Self> {
        if messages.is_none() {
            return None;
        }
        poison::peer_rates(&self.spent).before_close = Some(Rates::new(messages));
        Some(self)
    }
}

impl Default for PeerRates {
    /// 100 new calls a second and 1,000 messages, twice as many at once; the connection
    /// ends past 4,000 a second.
    fn default() -> Self {
        let rate = |per_second| Rate { per_second, burst: 2 * per_second };
        let spent = Spent {
            calls: Rates::new(rate(100)),
            messages: Rates::new(rate(1_000)),
            before_close: Some(Rates::new(rate(4_000))),
        };
        Self { spent: Mutex::new(spent) }
    }
}

impl MessageLimit for PeerRates {
    fn judge(&self, message: &PeerMessage<'_>) -> LimitVerdict {
        let (peer, now) = (Payer::from(message.sender), Instant::now());
        let mut spent = poison::peer_rates(&self.spent);
        let Spent { calls, messages, before_close } = &mut *spent;
        if before_close.as_mut().is_some_and(|rates| !rates.take(peer.clone(), now)) {
            return LimitVerdict::Close;
        }
        let opens = message.opens_a_call;
        if !messages.has_one(&peer, now) || (opens && !calls.has_one(&peer, now)) {
            return LimitVerdict::Refuse;
        }
        messages.take(peer.clone(), now);
        if opens {
            calls.take(peer, now);
        }
        LimitVerdict::Pass
    }
}

#[cfg(test)]
#[path = "limit_tests.rs"]
mod tests;
