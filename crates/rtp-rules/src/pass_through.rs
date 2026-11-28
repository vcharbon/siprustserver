//! Rule 11: through an element that does not touch RTP, every packet out
//! equals a packet in, within the delay bound; nothing is invented; what
//! the element did not forward is counted, by cause where the trace shows
//! it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;

use rtp_trace::{Fate, MediaRecord, Packet};

use crate::finding::Findings;
use crate::rule::Kind;

/// How long past the delay bound a packet in waits for its copy out: a
/// copy later than this is invented, and the packet in not forwarded.
pub(crate) const LATE_HORIZON_MS: u64 = 2000;

/// What a packet out must equal a packet in by: every field a record keeps
/// of it, its payload's length and hash included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    form: u8,
    source: u32,
    seq: u16,
    timestamp: u32,
    payload_type: u8,
    marker: bool,
    len: u16,
    padding: u8,
    hash: u64,
}

impl Key {
    fn of(record: &MediaRecord) -> Self {
        let hash = record.seen.hash.get();
        let none = Key {
            form: 0,
            source: 0,
            seq: 0,
            timestamp: 0,
            payload_type: 0,
            marker: false,
            len: 0,
            padding: 0,
            hash,
        };
        match record.seen.packet {
            Packet::Rtp(rtp) => Key {
                form: 1,
                source: rtp.ssrc.get(),
                seq: rtp.seq.get(),
                timestamp: rtp.timestamp.get(),
                payload_type: rtp.payload_type.get(),
                marker: rtp.marker,
                len: rtp.payload_len,
                padding: rtp.padding,
                hash,
            },
            Packet::Rtcp(rtcp) => Key {
                form: 2,
                source: rtcp.sender.map(|s| s.get()).unwrap_or_default(),
                payload_type: rtcp.first_type,
                len: u16::from(rtcp.packets),
                ..none
            },
            Packet::Unreadable { len } => Key { form: 3, len, ..none },
        }
    }

    /// The RTP numbering of the packet, by which a packet out that equals
    /// no packet in is told altered from invented.
    fn number(self) -> Option<(u32, u16)> {
        (self.form == 1).then_some((self.source, self.seq))
    }
}

/// A packet in, waiting for its copy out.
#[derive(Debug, Clone, Copy)]
struct Waiting {
    stamp: u64,
    ready_ms: u64,
    hop: (SocketAddr, SocketAddr),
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
    /// Sent on by the element, unchanged.
    pub forwarded: u64,
    /// Reached the element and never left it.
    pub not_forwarded: u64,
}

/// One hop in to an element (the sender's address, the element's) and what
/// became of the packets sent on it.
pub type Hop = ((SocketAddr, SocketAddr), Forwarding);

/// The elements that do not touch RTP, and the packets in that wait for
/// their copy out.
#[derive(Debug, Clone)]
pub(crate) struct PassThrough {
    elements: BTreeSet<SocketAddr>,
    delay_ms: u64,
    waiting: BTreeMap<Key, VecDeque<Waiting>>,
    numbers: BTreeMap<(u32, u16), u64>,
    deadlines: BTreeMap<(u64, u64), Key>,
    hops: BTreeMap<(SocketAddr, SocketAddr), Forwarding>,
}

impl PassThrough {
    pub(crate) fn new(elements: BTreeSet<SocketAddr>, delay_ms: u64) -> Self {
        Self {
            elements,
            delay_ms,
            waiting: BTreeMap::new(),
            numbers: BTreeMap::new(),
            deadlines: BTreeMap::new(),
            hops: BTreeMap::new(),
        }
    }

    /// `record`: a packet out of an element matched to one in, a packet in
    /// waiting for its copy, the packets in waiting past the horizon not
    /// forwarded.
    pub(crate) fn feed(&mut self, record: &MediaRecord, findings: &mut Findings) {
        self.expire(Some(record.at_ms), findings);
        if self.elements.contains(&record.from) {
            self.out(record, findings);
        }
        if self.elements.contains(&record.to) {
            self.arrived(record);
        }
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

    fn arrived(&mut self, record: &MediaRecord) {
        let hop = (record.from, record.to);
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
            Fate::Delivered { at_ms, .. } => at_ms,
            Fate::InFlight => record.at_ms,
        };
        let key = Key::of(record);
        self.waiting.entry(key).or_default().push_back(Waiting {
            stamp: record.stamp,
            ready_ms,
            hop,
        });
        if let Some(number) = key.number() {
            let n = self.numbers.entry(number).or_default();
            *n = n.saturating_add(1);
        }
        let deadline = ready_ms.saturating_add(self.delay_ms).saturating_add(LATE_HORIZON_MS);
        self.deadlines.insert((deadline, record.stamp), key);
    }

    fn out(&mut self, record: &MediaRecord, findings: &mut Findings) {
        let key = Key::of(record);
        match self.take(key, record.at_ms) {
            Some(waiting) => {
                if let Some(counts) = self.hops.get_mut(&waiting.hop) {
                    counts.forwarded = counts.forwarded.saturating_add(1);
                }
                let held = record.at_ms.saturating_sub(waiting.ready_ms);
                if held > self.delay_ms {
                    let bound = self.delay_ms;
                    findings.note(Kind::PassThroughLate, record, || {
                        format!("left the element {held} ms after it reached it, past {bound} ms")
                    });
                }
            }
            None => {
                let from = record.from;
                match key.number().filter(|n| self.numbers.contains_key(n)) {
                    Some((ssrc, seq)) => findings.note(Kind::PassThroughAltered, record, || {
                        format!("sequence {seq} of SSRC {ssrc:#010x} left {from} unlike it came in")
                    }),
                    None => findings.note(Kind::PassThroughInvented, record, || {
                        format!("left {from}, equal to no packet that reached it")
                    }),
                }
            }
        }
    }

    /// The earliest packet in equal to `key` that reached the element by
    /// `at_ms`, taken from the waiting ones.
    fn take(&mut self, key: Key, at_ms: u64) -> Option<Waiting> {
        let queue = self.waiting.get_mut(&key)?;
        let position = queue.iter().position(|w| w.ready_ms <= at_ms)?;
        let waiting = queue.remove(position)?;
        if queue.is_empty() {
            self.waiting.remove(&key);
        }
        self.forget(key, waiting);
        Some(waiting)
    }

    /// `waiting`, equal to `key`, no longer waits.
    fn forget(&mut self, key: Key, waiting: Waiting) {
        let deadline =
            waiting.ready_ms.saturating_add(self.delay_ms).saturating_add(LATE_HORIZON_MS);
        self.deadlines.remove(&(deadline, waiting.stamp));
        if let Some(number) = key.number() {
            match self.numbers.get_mut(&number) {
                Some(n) if *n > 1 => *n = n.saturating_sub(1),
                _ => {
                    self.numbers.remove(&number);
                }
            }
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
            self.forget(key, waiting);
            if let Some(counts) = self.hops.get_mut(&waiting.hop) {
                counts.not_forwarded = counts.not_forwarded.saturating_add(1);
            }
            let (from, to) = waiting.hop;
            let ssrc = (key.form != 3).then(|| rtp_wire::Ssrc::new(key.source));
            findings.note_on(
                Kind::PassThroughNotForwarded,
                stamp,
                waiting.ready_ms,
                (from, to, ssrc),
                || format!("reached {to} and never left it"),
            );
        }
    }
}
