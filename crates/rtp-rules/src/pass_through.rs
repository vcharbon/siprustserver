//! Rule 11: through an element that does not touch RTP, every packet out
//! equals a packet in that reached the port paired, at its arrival, with
//! the one it leaves, within the delay bound; nothing is invented, nothing
//! goes back to its source, across pairs or toward another pair's party;
//! what the element did not forward is counted, by cause where the trace
//! shows it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;

use rtp_trace::{Fate, MediaRecord};
use rtp_wire::{Seq, Ssrc};

use crate::copy_key::Key;
use crate::elements::Elements;
use crate::finding::{Facts, Findings, Original};
use crate::kept::{FlowIn, KeptFlow, Orders, Outcome};
use crate::losses;
use crate::rule::Kind;

/// How long past the delay bound a packet in waits for its copy out: a
/// copy later than this is invented, and the packet in not forwarded.
pub(crate) const LATE_HORIZON_MS: u64 = 2000;

/// A packet in, waiting for its copy out.
#[derive(Debug, Clone)]
struct Waiting {
    stamp: u64,
    sent_ms: u64,
    ready_ms: u64,
    /// The packet's source and the element's port it reached.
    hop: (SocketAddr, SocketAddr),
    /// The port paired with the one it reached, at its arrival.
    pair: Option<SocketAddr>,
    /// The facts the packet raised on its hop in, by kind.
    raised: Facts,
    /// Whether the trace saw it reach the element, and the signalling
    /// entitled it to be forwarded.
    owed: bool,
    /// The source it names, and its place in its flow's order.
    ssrc: Option<Ssrc>,
    place: u64,
}

impl Waiting {
    fn flow(&self) -> FlowIn {
        (self.hop.0, self.hop.1, self.ssrc)
    }
}

/// What became of the packets sent to an element on one hop in: its source
/// and the element's address it was sent to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Forwarding {
    /// The packets sent to the element on this hop.
    pub sent: u64,
    /// Lost on the wire before the element.
    pub lost: u64,
    /// Refused before the element: the sender's send, or the element's
    /// inbox.
    pub refused: u64,
    /// Sent toward the element's port once it released it, within the grace
    /// ([`Fate::Released`]).
    pub released: u64,
    /// Sent on by the element, unchanged, by the port paired with this
    /// hop's.
    pub forwarded: u64,
    /// Reached the element and never left it by the paired port.
    pub not_forwarded: u64,
}

/// One hop in to an element (the sender's address, the element's) and what
/// became of the packets sent on it.
pub type Hop = ((SocketAddr, SocketAddr), Forwarding);

/// The elements that do not touch RTP, and the packets in that wait for
/// their copy out.
#[derive(Debug, Clone)]
pub(crate) struct PassThrough {
    elements: Elements,
    delay_ms: u64,
    waiting: BTreeMap<Key, VecDeque<Waiting>>,
    /// Per RTP numbering, the packets in waiting under it, per port they
    /// reached.
    numbers: BTreeMap<(u32, u16), BTreeMap<SocketAddr, u64>>,
    deadlines: BTreeMap<(u64, u64), Key>,
    hops: BTreeMap<(SocketAddr, SocketAddr), Forwarding>,
    /// Per address, each element port it is a party of and the latest
    /// instant it showed it: it sent to the port, or the port forwarded it
    /// a copy.
    parties: BTreeMap<SocketAddr, BTreeMap<SocketAddr, u64>>,
    /// Per RTP source and the port its copies leave by, the sequence
    /// numbers of the packets waiting that the element owes, each with how
    /// many wait.
    held: BTreeMap<(u32, SocketAddr), BTreeMap<u16, u64>>,
    orders: Orders,
}

impl PassThrough {
    pub(crate) fn new(elements: Elements, delay_ms: u64) -> Self {
        Self {
            elements,
            delay_ms,
            waiting: BTreeMap::new(),
            numbers: BTreeMap::new(),
            deadlines: BTreeMap::new(),
            hops: BTreeMap::new(),
            parties: BTreeMap::new(),
            held: BTreeMap::new(),
            orders: Orders::default(),
        }
    }

    /// Of the `skipped` numbers after `highest` of `ssrc`, those of packets
    /// waiting that the element owes and whose copies leave by `out`: a gap
    /// they make on its copies is the element's keeping, which the measure
    /// counts.
    pub(crate) fn held(
        &self,
        ssrc: Ssrc,
        out: SocketAddr,
        (highest, skipped): (Seq, u16),
    ) -> BTreeSet<u16> {
        let Some(numbers) = self.held.get(&(ssrc.get(), out)) else { return BTreeSet::new() };
        let ranges = losses::after(highest, skipped).into_iter();
        ranges.flat_map(|range| numbers.range(range).map(|(n, _)| *n)).collect()
    }

    /// The measure's figures of each flow into an element whose element
    /// kept a packet it owed.
    pub(crate) fn kept(&self) -> Vec<KeptFlow> {
        self.orders.flows()
    }

    /// `record` as it leaves: the packets in waiting past the horizon not
    /// forwarded, then, out of an element, matched to a packet in: that
    /// packet, when `record` is its faithful copy.
    pub(crate) fn leaving(
        &mut self,
        record: &MediaRecord,
        findings: &mut Findings,
    ) -> Option<Original> {
        self.expire(Some(record.at_ms), findings);
        if !self.elements.is_port(record.from) {
            return None;
        }
        let packet_in = self.out(record, findings)?;
        Some(Original { sent_ms: packet_in.sent_ms, raised: packet_in.raised })
    }

    /// `record` judged, the facts it `raised`: sent to an element, it waits
    /// for its copy out, owed when the trace saw it reach the element and
    /// `owed` holds of the instant it did and of the port paired then.
    pub(crate) fn judged(
        &mut self,
        record: &MediaRecord,
        raised: Facts,
        owed: impl FnOnce(u64, Option<SocketAddr>) -> bool,
    ) {
        if self.elements.is_port(record.to) {
            self.arrived(record, raised, owed);
        }
    }

    /// Whether `at` is a port of an element.
    pub(crate) fn is_port(&self, at: SocketAddr) -> bool {
        self.elements.is_port(at)
    }

    /// The end of the trace: every packet in still waiting was not
    /// forwarded.
    pub(crate) fn close(&mut self, findings: &mut Findings) {
        self.expire(None, findings);
    }

    /// What became of the packets sent to an element, per hop in.
    pub(crate) fn hops(&self) -> Vec<Hop> {
        self.hops.iter().map(|(hop, f)| (*hop, *f)).collect()
    }

    fn arrived(
        &mut self,
        record: &MediaRecord,
        raised: Facts,
        owed: impl FnOnce(u64, Option<SocketAddr>) -> bool,
    ) {
        let hop = (record.from, record.to);
        self.shows_party(record.from, record.to, record.at_ms);
        let counts = self.hops.entry(hop).or_default();
        counts.sent = counts.sent.saturating_add(1);
        let ready_ms = match record.fate {
            Fate::Lost => {
                counts.lost = counts.lost.saturating_add(1);
                return;
            }
            Fate::Refused => {
                counts.refused = counts.refused.saturating_add(1);
                return;
            }
            Fate::Released => {
                counts.released = counts.released.saturating_add(1);
                return;
            }
            Fate::Delivered { at_ms, .. } => at_ms,
            Fate::InFlight => record.at_ms,
        };
        let key = Key::of(record);
        let pair = self.elements.paired(record.to, ready_ms);
        let owed = matches!(record.fate, Fate::Delivered { .. }) && owed(ready_ms, pair);
        let ssrc = key.ssrc();
        let place = self.orders.arrived((hop.0, hop.1, ssrc), ready_ms);
        let waiting = Waiting {
            stamp: record.stamp,
            sent_ms: record.at_ms,
            ready_ms,
            hop,
            pair,
            raised,
            owed,
            ssrc,
            place,
        };
        if let Some(held) = held_under(key, &waiting) {
            let n = self.held.entry(held.0).or_default().entry(held.1).or_default();
            *n = n.saturating_add(1);
        }
        self.waiting.entry(key).or_default().push_back(waiting);
        if let Some(number) = key.number() {
            let n = self.numbers.entry(number).or_default().entry(record.to).or_default();
            *n = n.saturating_add(1);
        }
        let deadline = ready_ms.saturating_add(self.delay_ms).saturating_add(LATE_HORIZON_MS);
        self.deadlines.insert((deadline, record.stamp), key);
    }

    /// `record`, out of the port `record.from`: the copy of a packet whose
    /// port was paired with it at its arrival (returned), else what it is
    /// instead. A copy toward the source of a packet equal to it is an echo
    /// whatever port it leaves by, and one toward a party of another port
    /// crossed; either leaves its packet waiting.
    fn out(&mut self, record: &MediaRecord, findings: &mut Findings) -> Option<Waiting> {
        let key = Key::of(record);
        let (port, at_ms) = (record.from, record.at_ms);
        let named = || key.named();
        if self.peek(key, at_ms, |w| w.hop.0 == record.to).is_some() {
            findings.note(Kind::PassThroughEchoed, record, || {
                format!("{} left {port} back to its source", named())
            });
            return None;
        }
        if self.peek(key, at_ms, |w| w.pair == Some(port)).is_some() {
            if let Some(other) = self.party_elsewhere(record.to, port, at_ms) {
                let to = record.to;
                findings.note(Kind::PassThroughCrossed, record, || {
                    format!("{} left {port} toward {to}, a party of {other}", named())
                });
                return None;
            }
            return self
                .take(key, at_ms, |w| w.pair == Some(port))
                .inspect(|waiting| self.forwarded(record, waiting, findings));
        }
        let paired = self.elements.is_paired_ever(port);
        if !paired {
            findings.note(Kind::PassThroughUnpaired, record, || {
                format!("left {port}, whose pair is not stated")
            });
            if let Some(waiting) = self.take(key, at_ms, |w| w.pair.is_none()) {
                self.forwarded(record, &waiting, findings);
                return Some(waiting);
            }
        }
        if let Some(w) = self.peek(key, at_ms, |_| true) {
            let (reached, then) = (w.hop.1, w.pair);
            findings.note(Kind::PassThroughCrossed, record, || {
                let then = then.map_or_else(|| "no port".to_string(), |q| q.to_string());
                format!(
                    "{} left {port}, having reached {reached}, paired then with {then}",
                    named()
                )
            });
            return None;
        }
        let pair = self.elements.paired(port, at_ms);
        let numbered = key
            .number()
            .and_then(|n| self.numbers.get(&n))
            .is_some_and(|ports| pair.map_or(!ports.is_empty(), |q| ports.contains_key(&q)));
        if numbered {
            findings.note(Kind::PassThroughAltered, record, || {
                format!("{} left {port} unlike it came in", named())
            });
        } else {
            findings.note(Kind::PassThroughInvented, record, || {
                format!("left {port}, equal to no packet that reached it")
            });
        }
        None
    }

    /// `record`, the copy of `waiting`: counted forwarded on its hop, and
    /// late past the delay bound.
    fn forwarded(&mut self, record: &MediaRecord, waiting: &Waiting, findings: &mut Findings) {
        if let Some(counts) = self.hops.get_mut(&waiting.hop) {
            counts.forwarded = counts.forwarded.saturating_add(1);
        }
        self.orders.ended(waiting.flow(), waiting.place, Outcome::Forwarded);
        self.shows_party(record.to, record.from, record.at_ms);
        let held = record.at_ms.saturating_sub(waiting.ready_ms);
        if held > self.delay_ms {
            let bound = self.delay_ms;
            findings.note(Kind::PassThroughLate, record, || {
                format!("left the element {held} ms after it reached it, past {bound} ms")
            });
        }
    }

    /// `party` showed at `at_ms` that it is a party of the element's `port`.
    fn shows_party(&mut self, party: SocketAddr, port: SocketAddr, at_ms: u64) {
        self.parties.entry(party).or_default().insert(port, at_ms);
    }

    /// Another port of the element that `party` is a party of, and `port`
    /// not, at `at_ms`: each showed since the latest pair of each port was
    /// stated, so a party of a port granted to an earlier session counts
    /// for neither. Of two ports copying toward an address that sends
    /// nothing, the first one's copy makes it a party, and the later is
    /// charged.
    fn party_elsewhere(
        &self,
        party: SocketAddr,
        port: SocketAddr,
        at_ms: u64,
    ) -> Option<SocketAddr> {
        let current = |at: SocketAddr, shown_ms: u64| {
            let since = |p: SocketAddr| self.elements.paired_since(p, at_ms).unwrap_or_default();
            shown_ms >= since(port) && shown_ms >= since(at)
        };
        let ports = self.parties.get(&party)?;
        if ports.get(&port).is_some_and(|shown| current(port, *shown)) {
            return None;
        }
        ports.iter().find(|(at, shown)| **at != port && current(**at, **shown)).map(|(at, _)| *at)
    }

    /// The earliest packet in equal to `key` that reached the element by
    /// `at_ms` and that `fits`.
    fn peek(&self, key: Key, at_ms: u64, fits: impl Fn(&Waiting) -> bool) -> Option<&Waiting> {
        self.waiting.get(&key)?.iter().find(|w| w.ready_ms <= at_ms && fits(w))
    }

    /// [`peek`](Self::peek)'s packet, taken from the waiting ones.
    fn take(&mut self, key: Key, at_ms: u64, fits: impl Fn(&Waiting) -> bool) -> Option<Waiting> {
        let queue = self.waiting.get_mut(&key)?;
        let position = queue.iter().position(|w| w.ready_ms <= at_ms && fits(w))?;
        let waiting = queue.remove(position)?;
        if queue.is_empty() {
            self.waiting.remove(&key);
        }
        self.forget(key, &waiting);
        Some(waiting)
    }

    /// `waiting`, equal to `key`, no longer waits.
    fn forget(&mut self, key: Key, waiting: &Waiting) {
        let deadline =
            waiting.ready_ms.saturating_add(self.delay_ms).saturating_add(LATE_HORIZON_MS);
        self.deadlines.remove(&(deadline, waiting.stamp));
        if let Some((at, seq)) = held_under(key, waiting) {
            if let Some(numbers) = self.held.get_mut(&at) {
                match numbers.get_mut(&seq) {
                    Some(n) if *n > 1 => *n = n.saturating_sub(1),
                    _ => {
                        numbers.remove(&seq);
                    }
                }
                if numbers.is_empty() {
                    self.held.remove(&at);
                }
            }
        }
        let Some(number) = key.number() else { return };
        let Some(ports) = self.numbers.get_mut(&number) else { return };
        match ports.get_mut(&waiting.hop.1) {
            Some(n) if *n > 1 => *n = n.saturating_sub(1),
            _ => {
                ports.remove(&waiting.hop.1);
            }
        }
        if ports.is_empty() {
            self.numbers.remove(&number);
        }
    }

    /// Every packet in whose horizon passed before `now_ms`, or every one
    /// still waiting when `None`: not forwarded.
    fn expire(&mut self, now_ms: Option<u64>, findings: &mut Findings) {
        let due: Vec<((u64, u64), Key)> = match now_ms {
            Some(now) => self.deadlines.range(..(now, 0)).map(|(at, key)| (*at, *key)).collect(),
            None => self.deadlines.iter().map(|(at, key)| (*at, *key)).collect(),
        };
        for ((_, stamp), key) in due {
            let Some(queue) = self.waiting.get_mut(&key) else { continue };
            let Some(position) = queue.iter().position(|w| w.stamp == stamp) else { continue };
            let Some(waiting) = queue.remove(position) else { continue };
            if queue.is_empty() {
                self.waiting.remove(&key);
            }
            self.forget(key, &waiting);
            if let Some(counts) = self.hops.get_mut(&waiting.hop) {
                counts.not_forwarded = counts.not_forwarded.saturating_add(1);
            }
            let (from, to) = waiting.hop;
            let (kind, fact, outcome) = if waiting.owed {
                let fact = format!("reached {to} and never left it");
                (Kind::PassThroughNotForwarded, fact, Outcome::Kept)
            } else {
                let fact = format!("sent to {to}, which owed it nothing");
                (Kind::PassThroughDropped, fact, Outcome::Dropped)
            };
            self.orders.ended(waiting.flow(), waiting.place, outcome);
            findings.note_on(kind, stamp, waiting.ready_ms, (from, to, key.ssrc()), || fact);
        }
    }
}

/// Where `waiting`, equal to `key`, is indexed among the packets the
/// element owes and holds: its RTP source and the port its copies leave
/// by, and its sequence number; `None` for a packet not owed, not RTP or
/// reaching a port paired with none.
fn held_under(key: Key, waiting: &Waiting) -> Option<((u32, SocketAddr), u16)> {
    let (ssrc, seq) = key.number().filter(|_| waiting.owed)?;
    Some(((ssrc, waiting.pair?), seq))
}
