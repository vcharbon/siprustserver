//! What a UA's dialog table reads of its lane's loss facts while the call
//! runs (ADR-0071): the run's recording on a run that declares a loss model
//! ([`LossVantage::from_wire`], ADR-0006), a load call's loss-fact store on
//! every load call. The table asks [`rfc_rules::loss`] its questions through
//! it, each answered three ways: a CSeq gone backwards, a CSeq skipping, a
//! request on a dialog a BYE or a final ended.

use std::net::SocketAddr;
use std::sync::Arc;

use rfc_rules::loss::{self, Explanation, Ident, LossFacts};
use rfc_rules::Kind;
use sip_message::SipRequest;

use super::dialog_end::{DialogEnd, Ending};
use super::table::{StampedBye, StampedEnd, StampedFinal};
use crate::agent::top_via_branch;

/// A lane's provider of the loss facts its UAs' dialog tables read.
pub trait LaneLosses: Send + Sync {
    /// The lane's loss facts as they stand.
    fn facts(&self) -> LossFacts;

    /// The place the provider's next event takes, for a provider that keeps
    /// no record of the arrivals and ends a table asks the place of: the
    /// table stamps them itself, a copy it took at the place its arrival
    /// carried ([`Sender::place`](super::Sender::place)). `None` for a
    /// provider whose record it searches ([`Self::end_known_at`],
    /// [`Self::higher_arrival`]).
    fn stamp(&self) -> Option<u64>;

    /// Where the sender of `request` learned of `end`, the end of its
    /// dialog, as the sender's own record states it; `None` where the
    /// provider keeps no record of the sender or that record shows no first
    /// copy of `request`, or no end the peer sent.
    fn end_known_at(&self, request: &SipRequest, end: DialogEnd) -> Option<u64>;

    /// Where the UA at `local` first took a request of `request`'s dialog
    /// numbered above it, as the UA's record states it; `None` where the
    /// provider keeps no such record or it shows none.
    fn higher_arrival(&self, local: SocketAddr, request: &SipRequest) -> Option<u64>;
}

/// One UA's vantage on its lane's loss facts: the UA's address and its
/// lane's provider.
#[derive(Clone)]
pub struct LossVantage {
    local: SocketAddr,
    lane: Arc<dyn LaneLosses>,
}

impl std::fmt::Debug for LossVantage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LossVantage({})", self.local)
    }
}

impl LossVantage {
    /// The vantage of the UA at `local` on `lane`.
    pub fn new(local: SocketAddr, lane: Arc<dyn LaneLosses>) -> Self {
        LossVantage { local, lane }
    }

    /// The place the lane's next event takes, where the table stamps places
    /// ([`LaneLosses::stamp`]).
    pub fn stamp(&self) -> Option<u64> {
        self.lane.stamp()
    }

    /// **RFC 3261 §12.2.2, §17.1.2.2.** `request`, taken from `sender`,
    /// numbered below its dialog's remote CSeq: explained where a copy of
    /// its transaction was lost toward the UA before the first request of the
    /// dialog numbered above it arrived ([`loss::cseq_backwards`]): the
    /// lane's record states that arrival, else `stamped_higher`, the table's
    /// stamp of it. A request with no top-Via branch names no transaction,
    /// and is no copy of any.
    pub fn cseq_backwards(
        &self,
        request: &SipRequest,
        sender: SocketAddr,
        stamped_higher: Option<u64>,
    ) -> Explanation {
        let ident = self.ident(request, sender);
        let higher_at = self.lane.higher_arrival(self.local, request).or(stamped_higher);
        match higher_at.filter(|_| ident.branch.is_some()) {
            Some(at) => loss::cseq_backwards(&self.lane.facts(), &ident, at),
            None => Explanation::NotExplained,
        }
    }

    /// **RFC 3261 §12.2.1.1.** `request`, taken from `sender`, numbered more
    /// than one above `last`, its dialog's remote CSeq: explained where every
    /// number between was a request of its sender on its dialog (its
    /// Call-ID and both tags) lost toward the UA ([`loss::cseq_gap`]).
    pub fn cseq_gap(&self, request: &SipRequest, sender: SocketAddr, last: u32) -> Explanation {
        let ident = self.ident(request, sender);
        let on_dialog = |d: &loss::Datagram| {
            d.ident.call_id == ident.call_id
                && d.ident.from_tag == ident.from_tag
                && d.ident.to_tag == ident.to_tag
        };
        let datagrams = self.lane.facts().datagrams.into_iter().filter(on_dialog).collect();
        let ends = (ident.src.as_str(), ident.dst.as_str());
        let numbers = (last, ident.cseq);
        loss::cseq_gap(
            &LossFacts { datagrams, ..LossFacts::default() },
            ends,
            &ident.call_id,
            numbers,
        )
    }

    /// **RFC 3261 §15.1.1, §12.3, §12.2.2.** `request`, taken from `sender`,
    /// on a dialog `end` ended: explained where its first copy was lost and
    /// left before its sender learned of the end
    /// ([`loss::request_on_an_ended_dialog`]): where the sender's record
    /// states when it learned, read there; else from `stamped`, the table's
    /// stamp of the BYE or the non-2xx final that ended it
    /// ([`loss::DialogEnd::of_end`]): the peer's own from its first copy,
    /// lost or not, so a first copy lost after it is not explained; the UA's
    /// own from its first copy delivered, after which it can't tell.
    pub(super) fn ended_dialog(
        &self,
        request: &SipRequest,
        sender: SocketAddr,
        (end, stamped): (DialogEnd, Option<StampedEnd>),
    ) -> Explanation {
        let facts = self.lane.facts();
        let ident = self.ident(request, sender);
        let at = match (self.lane.end_known_at(request, end), stamped, end.ending) {
            (Some(at), _, _) => loss::DialogEnd::AtSender(at),
            (None, Some(StampedEnd::Bye(bye)), Ending::Bye { .. }) => {
                let bye_ident = bye_of(&ident, &bye, end.by_peer);
                loss::DialogEnd::of_end(&facts, &bye_ident, end.by_peer, bye.at)
            }
            (None, Some(StampedEnd::Final(f)), Ending::Final { invite_cseq, .. }) => {
                let final_ident = final_of(&ident, &f, invite_cseq, end.by_peer);
                loss::DialogEnd::of_end(&facts, &final_ident, end.by_peer, f.at)
            }
            _ => return Explanation::NotExplained,
        };
        loss::request_on_an_ended_dialog(&facts, &ident, at)
    }

    /// The identity of `request` as the UA took it from `sender`.
    fn ident(&self, request: &SipRequest, sender: SocketAddr) -> Ident {
        let tag = |t: Option<&str>| t.filter(|t| !t.is_empty()).map(str::to_string);
        Ident {
            src: sender.to_string(),
            dst: self.local.to_string(),
            kind: Kind::Request { method: request.method().as_str().to_string() },
            call_id: request.call_id().to_string(),
            cseq: request.cseq().seq(),
            cseq_method: request.cseq().method().as_str().to_string(),
            branch: top_via_branch(request),
            from_tag: tag(request.from().tag()),
            to_tag: tag(request.to().tag()),
            rseq: None,
        }
    }
}

/// The identity of `bye`, the BYE on the dialog of `request` (as the UA took
/// it): sent by the request's sender when `by_peer`, its ends and tags then
/// the request's, else by the UA, its ends and tags the other way.
fn bye_of(request: &Ident, bye: &StampedBye, by_peer: bool) -> Ident {
    let ident = Ident {
        kind: Kind::Request { method: "BYE".to_string() },
        cseq: bye.cseq,
        cseq_method: "BYE".to_string(),
        branch: bye.branch.clone(),
        ..request.clone()
    };
    match by_peer {
        true => ident,
        false => Ident {
            src: ident.dst,
            dst: ident.src,
            from_tag: ident.to_tag,
            to_tag: ident.from_tag,
            ..ident
        },
    }
}

/// The identity of `ended`, the non-2xx final to the initial INVITE numbered
/// `invite_cseq` that ended the dialog of `request` (as the UA took it): sent
/// by the request's sender when `by_peer`, the UA its UAC, else by the UA,
/// the request's sender its UAC. Its To tag is its own fork's.
fn final_of(request: &Ident, ended: &StampedFinal, invite_cseq: u32, by_peer: bool) -> Ident {
    let (src, dst, uac_tag) = match by_peer {
        true => (&request.src, &request.dst, &request.to_tag),
        false => (&request.dst, &request.src, &request.from_tag),
    };
    Ident {
        src: src.clone(),
        dst: dst.clone(),
        kind: Kind::Response { status: ended.status },
        call_id: request.call_id.clone(),
        cseq: invite_cseq,
        cseq_method: "INVITE".to_string(),
        branch: ended.branch.clone(),
        from_tag: uac_tag.clone(),
        to_tag: ended.to_tag.clone(),
        rseq: None,
    }
}
