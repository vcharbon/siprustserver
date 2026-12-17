//! The copies a load call's store keeps: per message any copy of which the
//! loss model lost or held, every copy its endpoints sent or took, keyed as
//! the call's recording chains them (its record, its two ends, its bytes).
//! A copy no loss touches is kept only for a transaction's lifetime, on a
//! call whose loss model loses or holds: a later lost copy of the same bytes
//! finds the copies that went before it.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::time::Duration;

use rfc_rules::loss::{Datagram as Copied, Fate, Ident, LossFacts, Marks, Origin, Side as Record};
use rfc_rules::Kind;
use scenario_harness::held::HeldBytes;
use sip_message::sniff;
use tokio::time::Instant;

use crate::mux::Datagram;

/// How long the copies of one message keep coming: a transaction's timeout,
/// 64·T1 (RFC 3261 §17.1.1.2, §17.1.2.2, §17.2.1).
const COPY_SPAN: Duration = crate::timers::T1_64;

/// One copy as the store is told of it: the record it stands in, the lane of
/// the call's endpoint that sent or took it, the peer at the other end, its
/// fate, its place in the store's order, and how many responses its lane had
/// taken by then.
pub(super) struct Told<'a> {
    pub(super) record: Record,
    pub(super) lane: usize,
    pub(super) lane_key: &'a str,
    pub(super) peer: SocketAddr,
    pub(super) fate: Fate,
    pub(super) at: u64,
    pub(super) arrived: usize,
}

/// One message a copy of which was lost or held, with every copy kept.
pub(super) struct Touched {
    key: u64,
    pub(super) lane: usize,
    pub(super) record: Record,
    pub(super) ident: Ident,
    pub(super) marks: Marks,
    /// It carries a session description.
    pub(super) sdp: bool,
    /// A provisional sent reliably (RFC 3262 §3).
    pub(super) reliable: bool,
    pub(super) copies: Vec<Copy>,
}

/// One copy of a [`Touched`] message.
#[derive(Clone, Copy)]
pub(super) struct Copy {
    pub(super) fate: Fate,
    pub(super) at: u64,
    /// The responses its lane had taken when it was sent or taken.
    pub(super) arrived: usize,
}

/// A delivered copy no loss has touched yet, kept for [`COPY_SPAN`].
struct Recent {
    key: u64,
    at: u64,
    when: Instant,
}

/// The kept copies of one call.
pub(super) struct Copies {
    /// The call's loss model loses or holds copies: only then are recent
    /// copies kept.
    lossy: bool,
    touched: Vec<Touched>,
    recent: Vec<Recent>,
}

impl Copies {
    pub(super) fn new(lossy: bool) -> Self {
        Copies { lossy, touched: Vec::new(), recent: Vec::new() }
    }

    /// Whether the call's loss model loses or holds copies.
    pub(super) fn lossy(&self) -> bool {
        self.lossy
    }

    /// Keep `told`, a copy of `d`: in its message's chain when one of its
    /// copies was lost or held, this one included, or among the recent copies.
    /// The message kept, when this copy is in one.
    pub(super) fn copy(&mut self, told: &Told<'_>, d: &Datagram<'_>) -> Option<&Touched> {
        if told.fate == Fate::Delivered && !self.lossy && self.touched.is_empty() {
            return None;
        }
        let key = key_of(told.record, told.lane, told.peer, d.raw());
        let copy = Copy { fate: told.fate, at: told.at, arrived: told.arrived };
        if let Some(i) = self.touched.iter().position(|t| t.key == key) {
            self.touched[i].copies.push(copy);
            return self.touched.get(i);
        }
        self.forget_stale();
        if told.fate == Fate::Delivered {
            self.recent.push(Recent { key, at: told.at, when: Instant::now() });
            return None;
        }
        let ident = ident((told.record, told.lane_key, told.peer), d)?;
        let mut copies: Vec<Copy> = self
            .recent
            .iter()
            .filter(|r| r.key == key)
            .map(|r| Copy { fate: Fate::Delivered, at: r.at, arrived: 0 })
            .collect();
        self.recent.retain(|r| r.key != key);
        copies.push(copy);
        self.touched.push(Touched {
            key,
            lane: told.lane,
            record: told.record,
            ident,
            marks: marks(d),
            sdp: sniff::session_description(d.raw()).is_some(),
            reliable: d.id().reliable,
            copies,
        });
        self.touched.last()
    }

    /// Whether `d`, as the lane `lane` sends it to `peer`, is a message a
    /// copy of which was lost or held.
    pub(super) fn sent_touched(&self, lane: usize, peer: SocketAddr, d: &Datagram<'_>) -> bool {
        if self.touched.is_empty() {
            return false;
        }
        let key = key_of(Record::Sender, lane, peer, d.raw());
        self.touched.iter().any(|t| t.key == key)
    }

    /// Forget the recent copies older than [`COPY_SPAN`].
    fn forget_stale(&mut self) {
        let now = Instant::now();
        let fresh = self.recent.iter().position(|r| now.duration_since(r.when) < COPY_SPAN);
        self.recent.drain(..fresh.unwrap_or(self.recent.len()));
    }

    /// The messages kept, in the order their first kept copy was told.
    pub(super) fn touched(&self) -> &[Touched] {
        &self.touched
    }

    /// The loss facts of the call's vantage: every kept copy, in the store's
    /// order.
    pub(super) fn loss_facts(&self) -> LossFacts {
        let mut datagrams: Vec<Copied> = self
            .touched
            .iter()
            .flat_map(|t| {
                t.copies.iter().map(|c| Copied {
                    ident: t.ident.clone(),
                    marks: t.marks.clone(),
                    fate: c.fate,
                    side: t.record,
                    at: c.at,
                })
            })
            .collect();
        datagrams.sort_by_key(|d| d.at);
        LossFacts { datagrams, ..LossFacts::default() }
    }
}

/// The chain key of a copy: its record, its lane, its peer and its bytes,
/// hashed so the store copies none of them.
fn key_of(record: Record, lane: usize, peer: SocketAddr, raw: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    (record == Record::Sender, lane, peer, raw).hash(&mut h);
    h.finish()
}

/// The identity of `d` as the endpoint of lane key `lane` sent it to `peer`
/// (`record` its sender's) or took it from `peer` (its taker's), its two ends
/// named as the recording names them. `None` for a datagram that names
/// neither a method nor a status.
pub(super) fn ident(
    (record, lane, peer): (Record, &str, SocketAddr),
    d: &Datagram<'_>,
) -> Option<Ident> {
    let id = d.id();
    let kind = match (id.method, id.status) {
        (Some(method), _) => Kind::Request { method: method.to_string() },
        (None, Some(status)) => Kind::Response { status },
        (None, None) => return None,
    };
    let (lane, peer) = (lane.to_string(), peer.to_string());
    let (src, dst) = match record {
        Record::Sender => (lane, peer),
        Record::Taker => (peer, lane),
    };
    let from_tag = Some(sniff::from_tag(d.raw())).filter(|t| !t.is_empty());
    Some(Ident {
        src,
        dst,
        kind,
        call_id: id.call_id.unwrap_or_default().to_string(),
        cseq: id.cseq.unwrap_or_default(),
        cseq_method: id.cseq_method.unwrap_or_default().to_string(),
        branch: id.branch.map(str::to_string),
        from_tag,
        to_tag: id.to_tag.map(str::to_string),
        rseq: id.rseq,
    })
}

/// The header and description facts the explanations read off `d`.
fn marks(d: &Datagram<'_>) -> Marks {
    let id = d.id();
    Marks {
        allow: !sniff::header_values(d.raw(), "Allow").is_empty(),
        unsupported: !sniff::header_values(d.raw(), "Unsupported").is_empty(),
        rack: id.rack_rseq.zip(id.rack_cseq),
        origin: Origin::read(d.raw()),
    }
}

impl HeldBytes for Copies {
    fn held_bytes(&self) -> usize {
        let Copies { lossy: _, touched, recent } = self;
        touched.held_bytes() + recent.capacity() * std::mem::size_of::<Recent>()
    }
}

impl HeldBytes for Touched {
    fn held_bytes(&self) -> usize {
        let Touched { key: _, lane: _, record: _, ident, marks, sdp: _, reliable: _, copies } =
            self;
        let Marks { allow: _, unsupported: _, rack: _, origin } = marks;
        let origin = origin.as_ref().map_or(0, |o| o.session.held_bytes());
        let Ident {
            src,
            dst,
            kind,
            call_id,
            cseq: _,
            cseq_method,
            branch,
            from_tag,
            to_tag,
            rseq: _,
        } = ident;
        let kind = match kind {
            Kind::Request { method } => method.held_bytes(),
            Kind::Response { .. } => 0,
        };
        src.held_bytes()
            + dst.held_bytes()
            + kind
            + call_id.held_bytes()
            + cseq_method.held_bytes()
            + branch.held_bytes()
            + from_tag.held_bytes()
            + to_tag.held_bytes()
            + origin
            + copies.capacity() * std::mem::size_of::<Copy>()
    }
}
