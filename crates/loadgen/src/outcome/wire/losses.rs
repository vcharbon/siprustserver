//! What a side's in-dialog finals read of the call's loss-fact store: the
//! place a datagram takes in the store's order, the explanation of a
//! refusal a lost copy may cause, and of one another side's UA gave, relayed
//! (ADR-0071).

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, Weak};

use rfc_rules::loss::{
    refused_on_an_ended_dialog, refused_out_of_order, relayed_refusal, Ident, LossFacts,
};
use rfc_rules::Kind;
use scenario_harness::LossRefusal;

use super::WireFailure;
use crate::loss_store::{answered_request, LossStore};
use crate::mux::{Datagram, Lane};

/// The call's loss-fact store as its outcome facts read it, shared by every
/// clone of the facts' [`CallWire`](super::CallWire); none until the store is
/// made, so a call with none reads no loss.
#[derive(Clone, Default)]
pub(super) struct StoreView(Arc<OnceLock<Weak<LossStore>>>);

impl StoreView {
    /// Read the store `store` from now on.
    pub(super) fn set(&self, store: Weak<LossStore>) {
        let _ = self.0.set(store);
    }

    fn store(&self) -> Option<Arc<LossStore>> {
        self.0.get()?.upgrade()
    }

    /// The place the next copy the store is told takes ([`LossStore::place`]).
    pub(super) fn place(&self) -> u64 {
        self.store().map_or(0, |s| s.place())
    }

    /// Whether the call's loss model loses or holds copies: with none, no
    /// loss explains a final.
    pub(super) fn lossy(&self) -> bool {
        self.store().is_some_and(|s| s.lossy())
    }

    fn facts(&self) -> LossFacts {
        self.store().map(|s| s.loss_facts()).unwrap_or_default()
    }
}

/// An in-dialog request a side sent while another of its requests awaited a
/// final: what names it beside the refused request's dialog, when its first
/// copy was sent, and that copy's place.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct SentRequest {
    pub(super) to_tag: String,
    pub(super) cseq: u32,
    pub(super) method: String,
    pub(super) branch: Option<String>,
    pub(super) sent_at: i64,
    pub(super) placed: u64,
}

/// A final as the side's endpoint took it: its lane, the peer that sent it,
/// its place in the store's order, and the store.
pub(super) struct Answer<'a> {
    pub(super) code: u16,
    pub(super) d: &'a Datagram<'a>,
    pub(super) lane: &'a Lane,
    pub(super) peer: SocketAddr,
    pub(super) at: u64,
    pub(super) view: &'a StoreView,
}

impl Answer<'_> {
    /// The refused request, as the side sent it.
    fn request(&self) -> Option<Ident> {
        answered_request(self.lane, self.peer, self.d)
    }

    /// Whether the call's losses excuse this 481 to the request the side
    /// first sent at `placed`: a BYE of its peer on its dialog lost on its
    /// way to the side before the 481 arrived ([`refused_on_an_ended_dialog`]).
    pub(super) fn on_an_ended_dialog(&self, placed: u64) -> bool {
        self.request().is_some_and(|request| {
            refused_on_an_ended_dialog(&self.view.facts(), &request, (placed, self.at)).excuses()
        })
    }

    /// Whether the call's losses excuse this 500: its request's copy the
    /// peer took left behind one of `sent`, the side's requests of a higher
    /// CSeq on its dialog sent before the 500 arrived ([`refused_out_of_order`]).
    pub(super) fn out_of_order(&self, sent: &[SentRequest]) -> bool {
        let Some(request) = self.request() else { return false };
        let overtakers: Vec<(Ident, u64)> = sent
            .iter()
            .filter(|s| {
                request.to_tag.as_deref() == Some(s.to_tag.as_str())
                    && s.cseq > request.cseq
                    && s.placed < self.at
            })
            .map(|s| (overtaker(&request, s), s.placed))
            .collect();
        refused_out_of_order(&self.view.facts(), &request, &overtakers).excuses()
    }

    /// The places of a failure this final gives the request the side first
    /// sent at `placed`, on a call with a store ([`WireFailure::placed`]).
    pub(super) fn failed(&self, placed: u64) -> Option<(u64, u64)> {
        self.view.store().map(|_| (placed, self.at))
    }
}

/// Which of `side`'s `failures` stay (`side`: the callee leg's role, `None`:
/// the caller): each of `refusals` another party gave excuses at most one
/// failure of its method and status, the first whose request left before the
/// refusal and failed after it, as far as the refusal's own explanation goes
/// ([`relayed_refusal`]). A refusal never excuses one on its own party's
/// side, nor one with no places.
pub(super) fn relayed(
    failures: &[WireFailure],
    side: Option<&str>,
    refusals: &[LossRefusal],
) -> Vec<bool> {
    let mut kept = vec![true; failures.len()];
    for r in refusals.iter().filter(|r| r.leg.as_deref() != side) {
        let carried = |f: &WireFailure| {
            f.method == r.method
                && f.code == Some(r.code)
                && f.placed.is_some_and(|p| relayed_refusal(r.explained, r.placed, p).excuses())
        };
        let relayed = failures.iter().zip(&kept).position(|(f, k)| *k && carried(f));
        if let Some(i) = relayed {
            kept[i] = false;
        }
    }
    kept
}

/// `failures` less those `kept` marks excused.
pub(super) fn retain(failures: &mut Vec<WireFailure>, kept: &[bool]) {
    let mut marks = kept.iter();
    failures.retain(|_| marks.next().copied().unwrap_or(true));
}

/// The identity of `s`, a request of `request`'s dialog its side sent to the
/// same peer.
fn overtaker(request: &Ident, s: &SentRequest) -> Ident {
    Ident {
        kind: Kind::Request { method: s.method.clone() },
        cseq: s.cseq,
        cseq_method: s.method.clone(),
        branch: s.branch.clone(),
        ..request.clone()
    }
}

#[cfg(test)]
#[path = "losses_tests.rs"]
mod tests;
