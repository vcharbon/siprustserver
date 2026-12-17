//! The loss-fact view: per message of which the record states a copy lost or
//! held, every copy of it the record states, with its fate and its place in
//! the record's order. It sits beside the [`Msg`] stream and is read by the
//! explanations only.

use sip_message::exchange::DialogId;
use sip_message::sdp_doc::{self, SdpOrigin};
use sip_message::sniff;

use crate::wire::{Endpoint, Kind, Msg};

/// What became of one copy of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// It reached its taker.
    Delivered,
    /// The loss model dropped it: its taker never took it.
    Lost,
    /// The network held it back: its taker took it late.
    Held,
}

/// The record a datagram stands in: its sender's, at departure, or its
/// taker's, at arrival.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    Sender,
    Taker,
}

/// What every copy of one message shares: its two ends and the identity the
/// message view reads off it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    pub src: Endpoint,
    pub dst: Endpoint,
    pub kind: Kind,
    pub call_id: String,
    pub cseq: u32,
    pub cseq_method: String,
    /// The top-Via branch, `None` where the message carried none.
    pub branch: Option<String>,
    pub from_tag: Option<String>,
    pub to_tag: Option<String>,
    /// A provisional response's `RSeq` (RFC 3262 §7.1): a reliable
    /// provisional's retransmission keeps it, the next reliable provisional
    /// takes the next ([`ProvisionalId`](sip_message::exchange::ProvisionalId)).
    /// `None` on any other message, where the message states none, or where
    /// the vantage carried no header bytes.
    pub rseq: Option<u64>,
}

impl Ident {
    /// The identity of the message view's `m`.
    pub fn of(m: &Msg) -> Ident {
        let provisional = m.status().is_some_and(|s| (101..200).contains(&s));
        let rseq = provisional.then_some(m.head.as_deref()).flatten().and_then(sniff::rseq_of);
        Ident {
            src: m.src.clone(),
            dst: m.dst.clone(),
            kind: m.kind.clone(),
            call_id: m.call_id.clone(),
            cseq: m.cseq,
            cseq_method: m.cseq_method.clone(),
            branch: m.via_branch.clone(),
            from_tag: m.from_tag.clone(),
            to_tag: m.to_tag.clone(),
            rseq,
        }
    }

    /// Whether `other` is a copy of this message: the same identity, its ends
    /// the same parties ([`same_party`]). The `RSeq` tells copies apart where
    /// this message states one; one stating none matches the copies of any.
    fn copied_by(&self, other: &Ident) -> bool {
        same_party(&self.src, &other.src)
            && same_party(&self.dst, &other.dst)
            && self.kind == other.kind
            && self.call_id == other.call_id
            && self.cseq == other.cseq
            && self.cseq_method.eq_ignore_ascii_case(&other.cseq_method)
            && self.branch == other.branch
            && self.from_tag == other.from_tag
            && self.to_tag == other.to_tag
            && (self.rseq.is_none() || self.rseq == other.rseq)
    }

    /// This message's identity as the reliable provisional of `RSeq` `rseq`.
    pub(super) fn with_rseq(&self, rseq: u64) -> Ident {
        Ident { rseq: Some(rseq), ..self.clone() }
    }

    /// Whether this is the request `method`.
    pub(super) fn is_request(&self, method: &str) -> bool {
        matches!(&self.kind, Kind::Request { method: m } if m.eq_ignore_ascii_case(method))
    }

    /// Whether this is a request that takes a CSeq number of its own: an ACK or
    /// a CANCEL reuses its INVITE's.
    pub(super) fn is_numbered_request(&self) -> bool {
        matches!(&self.kind, Kind::Request { .. })
            && !self.is_request("ACK")
            && !self.is_request("CANCEL")
    }

    /// The response status, or `None` on a request.
    pub(super) fn status(&self) -> Option<u16> {
        match &self.kind {
            Kind::Response { status } => Some(*status),
            Kind::Request { .. } => None,
        }
    }

    /// The dialog this message names, both directions of it alike.
    pub(super) fn dialog(&self) -> DialogId<'_> {
        let (from, to) = (self.from_tag.as_deref(), self.to_tag.as_deref());
        DialogId::new(&self.call_id, from.unwrap_or_default(), to.unwrap_or_default())
    }

    /// Whether this message travelled from `src` to `dst`.
    pub(super) fn between(&self, src: &str, dst: &str) -> bool {
        same_party(&self.src, src) && same_party(&self.dst, dst)
    }
}

/// The header and description facts an explanation reads off a copy, read
/// by the provider through `sip_message`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Marks {
    /// It carries an `Allow` row.
    pub allow: bool,
    /// It carries an `Unsupported` row.
    pub unsupported: bool,
    /// A request's `RAck`: the response-num and the CSeq-num it acknowledges
    /// (RFC 3262 §7.2).
    pub rack: Option<(u64, u32)>,
    /// The `o=` line of its session description, as [`Origin::read`] reads
    /// it.
    pub origin: Option<Origin>,
}

/// A session description's `o=` line (RFC 4566 §5.2), as a mark: the
/// session it names and the version it states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The five fields naming the session (username, sess-id, nettype,
    /// addrtype, address), one space apart: two descriptions of one session
    /// state the same.
    pub session: String,
    pub version: u64,
}

impl Origin {
    /// The mark of `origin`.
    pub fn of(origin: &SdpOrigin) -> Origin {
        let SdpOrigin { username, session_id, nettype, addrtype, unicast_address, .. } = origin;
        Origin {
            session: format!("{username} {session_id} {nettype} {addrtype} {unicast_address}"),
            version: origin.session_version,
        }
    }

    /// The `o=` line the datagram `raw` states: its session description
    /// ([`sniff::session_description`]) read by [`sdp_doc::parse_origin`].
    /// `None` where it carries no description, or one with no readable `o=`
    /// line.
    pub fn read(raw: &[u8]) -> Option<Origin> {
        sdp_doc::parse_origin(sniff::session_description(raw)?).map(|o| Origin::of(&o))
    }
}

/// One copy of a message, as one record states it.
#[derive(Debug, Clone)]
pub struct Datagram {
    pub ident: Ident,
    pub marks: Marks,
    pub fate: Fate,
    pub side: Side,
    /// Its place in the record's total order of the call's events: its
    /// departure in a sender's record, its arrival (or drop on arrival) in a
    /// taker's. An order, never a duration.
    pub at: u64,
}

/// The loss facts of one vantage: for every message of which a record states
/// a copy lost or held, every copy of it that record states. A message none
/// of whose copies was lost or held is not here: its first copy is the one
/// the message view holds.
#[derive(Debug, Clone, Default)]
pub struct LossFacts {
    pub datagrams: Vec<Datagram>,
    /// Every copy of each message a record states more than one copy of and
    /// no loss or hold touched: what counts the copies a taker took of a
    /// re-sent message. A provider that states none
    /// leaves it empty, and each such message reads as taken once.
    pub repeated: Vec<Datagram>,
}

impl LossFacts {
    /// Whether a copy the loss model dropped, travelling from `src` to `dst`,
    /// is one `which` admits.
    pub(super) fn lost(&self, src: &str, dst: &str, which: impl Fn(&Datagram) -> bool) -> bool {
        self.lost_count(src, dst, which) > 0
    }

    /// How many copies the loss model dropped, travelling from `src` to `dst`,
    /// `which` admits.
    pub(super) fn lost_count(
        &self,
        src: &str,
        dst: &str,
        which: impl Fn(&Datagram) -> bool,
    ) -> usize {
        let lost = |d: &&Datagram| d.fate == Fate::Lost && d.ident.between(src, dst) && which(d);
        self.datagrams.iter().filter(lost).count()
    }

    /// The place of the first copy any record states travelling from `src`
    /// to `dst` that `which` admits, lost, held or delivered.
    pub(super) fn first_at(
        &self,
        src: &str,
        dst: &str,
        which: impl Fn(&Datagram) -> bool,
    ) -> Option<u64> {
        let all = self.datagrams.iter().chain(&self.repeated);
        all.filter(|d| d.ident.between(src, dst) && which(d)).map(|d| d.at).min()
    }

    /// The place of the first copy of `m` the record `side` states, of any
    /// fate.
    pub(super) fn first_copy_at(&self, m: &Ident, side: Side) -> Option<u64> {
        let all = self.datagrams.iter().chain(&self.repeated);
        all.filter(|d| d.side == side && m.copied_by(&d.ident)).map(|d| d.at).min()
    }

    /// The places of the copies of `m` its taker took: as its taker's record
    /// states them where it states any, else its sender's copies the loss
    /// model kept, a held copy taken late. `None` where no record states a
    /// copy: it went once and arrived.
    pub(super) fn taken(&self, m: &Ident) -> Option<Vec<u64>> {
        let stated = |side: Side| -> Vec<&Datagram> {
            let all = self.datagrams.iter().chain(&self.repeated);
            all.filter(|d| d.side == side && m.copied_by(&d.ident)).collect()
        };
        [Side::Taker, Side::Sender]
            .into_iter()
            .map(stated)
            .find(|c| !c.is_empty())
            .map(|c| c.into_iter().filter(|d| d.fate != Fate::Lost).map(|d| d.at).collect())
    }

    /// The copies of `m` one record states: its sender's where that record
    /// holds any, else its taker's.
    pub(super) fn copies_of<'a>(&'a self, m: &Ident) -> Copies<'a> {
        let of = |side| -> Vec<&'a Datagram> {
            self.datagrams.iter().filter(|d| d.side == side && m.copied_by(&d.ident)).collect()
        };
        let sent = of(Side::Sender);
        Copies(if sent.is_empty() { of(Side::Taker) } else { sent })
    }

    /// The place of the first copy of `m` its taker took: where the record
    /// states copies of `m`, the first not lost ([`Copies::first_taken`]),
    /// else `seen_at`, its one copy's place in the message view. `None` where
    /// every copy the record states was lost.
    pub(super) fn first_taken_or(&self, m: &Ident, seen_at: u64) -> Option<u64> {
        let copies = self.copies_of(m);
        if copies.any() {
            copies.first_taken()
        } else {
            Some(seen_at)
        }
    }
}

/// The copies one record states of one message, in no order.
pub(super) struct Copies<'a>(Vec<&'a Datagram>);

impl Copies<'_> {
    /// Whether the record states any copy of the message: one was lost or held.
    pub(super) fn any(&self) -> bool {
        !self.0.is_empty()
    }

    /// Whether the record states a copy lost.
    pub(super) fn any_lost(&self) -> bool {
        self.0.iter().any(|d| d.fate == Fate::Lost)
    }

    /// Whether the record states copies and every one was lost: the taker took
    /// none.
    pub(super) fn all_lost(&self) -> bool {
        self.any() && self.0.iter().all(|d| d.fate == Fate::Lost)
    }

    /// The place of the first copy the taker took, or of the first a hold
    /// delayed; `None` where every copy the record states was lost.
    pub(super) fn first_taken(&self) -> Option<u64> {
        self.0.iter().filter(|d| d.fate != Fate::Lost).map(|d| d.at).min()
    }

    /// The first copy the record states.
    pub(super) fn first(&self) -> Option<&Datagram> {
        self.0.iter().copied().min_by_key(|d| d.at)
    }
}

/// Whether the endpoints `a` and `b` name one party: the same token, or the
/// same socket where either names no `#label` (a taker reads its peer's socket,
/// a sender's record labels its own lane).
fn same_party(a: &str, b: &str) -> bool {
    a == b || ((!a.contains('#') || !b.contains('#')) && socket(a) == socket(b))
}

/// The socket an endpoint names, its `#label` left off.
fn socket(endpoint: &str) -> &str {
    endpoint.split('#').next().unwrap_or(endpoint)
}
