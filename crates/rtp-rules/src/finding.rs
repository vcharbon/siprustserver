//! A finding, and the findings of a check: one per kind and flow, the first
//! occurrence's stamp, instant and fact kept, the later ones counted.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use rtp_trace::MediaRecord;
use rtp_wire::Ssrc;

use crate::rule::{Kind, Level, Purpose, Rule};

/// One kind of fact on one flow: where it was first seen, what it was, and
/// how many times it was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    pub level: Level,
    /// The source of the packet the fact is about.
    pub from: SocketAddr,
    pub to: SocketAddr,
    /// The source the packet names; `None` for a datagram that names none.
    pub ssrc: Option<Ssrc>,
    /// The trace's stamp of the first packet it was seen at.
    pub stamp: u64,
    /// The trace's instant of that packet, in milliseconds.
    pub at_ms: u64,
    /// The first occurrence, in a few words: `sequence 1042 after 1040`.
    pub fact: String,
    /// The occurrences on this flow, the first included.
    pub count: u64,
    /// The trace's stamps of the packets it was seen at, each once.
    pub stamps: Vec<u64>,
}

impl Finding {
    pub const fn rule(&self) -> Rule {
        self.kind.rule()
    }

    /// Whether it fails a test.
    pub fn gates(&self) -> bool {
        self.level == Level::Gate
    }

    /// The address whose owner the finding holds responsible: the packet's
    /// source, but the element's port it reached for what the element did
    /// with it or must not have held (ADR-0082 §6).
    pub const fn charged(&self) -> SocketAddr {
        if self.kind.charges_the_taker() {
            self.to
        } else {
            self.from
        }
    }
}

/// The facts a record raised, one per kind.
pub(crate) type Facts = BTreeMap<Kind, String>;

/// The key one finding is counted under.
type Key = (Kind, SocketAddr, SocketAddr, Option<Ssrc>);

/// The packet in of an element's faithful copy: when it was sent to the
/// element, and the facts it raised on its hop in.
#[derive(Debug, Clone)]
pub(crate) struct Original {
    pub sent_ms: u64,
    pub raised: Facts,
}

/// The record the rules judge now: its stamp, the facts its packet in
/// raised when it is an element's faithful copy, and the facts it raised.
#[derive(Debug, Clone, Default)]
struct Current {
    stamp: u64,
    inherited: Facts,
    raised: Facts,
}

/// The findings of a check in the order each was first seen.
#[derive(Debug, Clone)]
pub(crate) struct Findings {
    purpose: Purpose,
    list: Vec<Finding>,
    by_key: BTreeMap<Key, usize>,
    current: Option<Current>,
}

impl Findings {
    pub(crate) fn new(purpose: Purpose) -> Self {
        Self { purpose, list: Vec::new(), by_key: BTreeMap::new(), current: None }
    }

    /// The rules judge the record at `stamp` from now on; a fact in
    /// `inherited`, which its packet in already raised, is not raised again.
    pub(crate) fn begin(&mut self, stamp: u64, inherited: Facts) {
        self.current = Some(Current { stamp, inherited, raised: Facts::new() });
    }

    /// Whether the record begun last is a faithful copy whose packet in
    /// raised `fact` of `kind`.
    pub(crate) fn inherits(&self, kind: Kind, fact: &str) -> bool {
        let inherited = self.current.as_ref().and_then(|c| c.inherited.get(&kind));
        inherited.is_some_and(|raised| raised == fact)
    }

    /// The facts the record begun last raised, its judging over.
    pub(crate) fn end(&mut self) -> Facts {
        self.current.take().map(|c| c.raised).unwrap_or_default()
    }

    /// `kind` seen at `record`: a new finding of `fact` when it is the
    /// first of its kind on the record's flow, else one more of it; nothing
    /// when the record is a faithful copy whose packet in raised the same
    /// fact (the element did nothing).
    pub(crate) fn note(&mut self, kind: Kind, record: &MediaRecord, fact: impl FnOnce() -> String) {
        let ssrc = record.seen.ssrc();
        let flow = (record.from, record.to, ssrc);
        let Some(current) = self.current.as_mut().filter(|c| c.stamp == record.stamp) else {
            self.note_on(kind, record.stamp, record.at_ms, flow, fact);
            return;
        };
        let fact = fact();
        let inherited = current.inherited.get(&kind) == Some(&fact);
        current.raised.entry(kind).or_insert_with(|| fact.clone());
        if !inherited {
            self.note_on(kind, record.stamp, record.at_ms, flow, || fact);
        }
    }

    /// `kind` seen at stamp `stamp` and instant `at_ms` on `flow`.
    pub(crate) fn note_on(
        &mut self,
        kind: Kind,
        stamp: u64,
        at_ms: u64,
        flow: (SocketAddr, SocketAddr, Option<Ssrc>),
        fact: impl FnOnce() -> String,
    ) {
        let (from, to, ssrc) = flow;
        let key = (kind, from, to, ssrc);
        if let Some(found) = self.by_key.get(&key).and_then(|i| self.list.get_mut(*i)) {
            found.count = found.count.saturating_add(1);
            if found.stamps.last() != Some(&stamp) {
                found.stamps.push(stamp);
            }
            return;
        }
        self.by_key.insert(key, self.list.len());
        let level = kind.level(self.purpose);
        self.list.push(Finding {
            kind,
            level,
            from,
            to,
            ssrc,
            stamp,
            at_ms,
            fact: fact(),
            count: 1,
            stamps: vec![stamp],
        });
    }

    pub(crate) fn into_vec(self) -> Vec<Finding> {
        self.list
    }
}
