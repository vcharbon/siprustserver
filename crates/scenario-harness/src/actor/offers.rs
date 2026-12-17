//! Where the offer of a dialog-creating INVITE rides, as one endpoint tracks
//! it (RFC 3261 §13.2.1, RFC 3262 §5).
//!
//! An INVITE that carries a description makes the offer, and each early
//! dialog's first reliable provisional or its 2xx carries the answer. An
//! INVITE that carries none leaves the offer to the callee: per early dialog,
//! the first reliable provisional carries it and the PRACK the answer, or, when
//! no reliable provisional did, the 2xx carries it and the ACK the answer. No
//! other provisional of that dialog carries a description, and the 2xx after
//! an early offer carries none (RFC 6337 §3.1). A callee that answered the
//! INVITE's offer in a dialog's reliable provisional repeats that answer in
//! the 2xx unless it is drawn bare, which states none there (RFC 3261 §13.2.1).

use std::collections::HashSet;

use sip_message::SipResponse;

/// One endpoint's reading of its INVITE transaction's offer.
#[derive(Debug, Default)]
pub(super) struct Offers {
    /// Caller: the INVITE it originated carried a description.
    pub(super) invite_offered: bool,
    /// The early dialogs whose offer a reliable provisional carried: by the
    /// callee's tag on both sides, the caller's PRACK having answered it.
    early: HashSet<String>,
    /// Callee: its 2xx states no description on a dialog whose reliable
    /// provisional answered the INVITE's offer.
    bare_final: bool,
    /// Each early dialog's offer and answer as far as a later message depends
    /// on them. Boxed: the endpoint holds its state for the call.
    settling: Box<Settling>,
}

/// The early dialogs' offers and answers: where a caller's UPDATE may carry an
/// offer, and where a callee's reliable provisional answered.
#[derive(Debug, Default)]
struct Settling {
    /// The PRACKs, by their early dialog's tag and CSeq, to a reliable
    /// provisional that carried a description.
    described_pracks: HashSet<(String, u32)>,
    /// The early dialogs whose described reliable provisional's PRACK drew a
    /// 2xx: an UPDATE there may carry an offer (RFC 3311 §5.1).
    settled: HashSet<String>,
    /// Caller: the early dialogs whose reliable provisional answered the
    /// INVITE's offer.
    answered_early: HashSet<String>,
    /// Callee: the early dialogs whose reliable provisional carried the answer
    /// to the INVITE's offer.
    answered: HashSet<String>,
}

impl Offers {
    /// A fresh reading; `bare_final` as [`Self::final_carries`] reads it.
    pub(super) fn new(bare_final: bool) -> Self {
        Self { bare_final, ..Self::default() }
    }

    /// Forget the early dialogs of a previous INVITE.
    pub(super) fn reset(&mut self) {
        self.early.clear();
        *self.settling = Settling::default();
    }

    /// Caller: the PRACK `cseq` acknowledges the reliable provisional `resp`.
    pub(super) fn prack_sent(&mut self, resp: &SipResponse, cseq: u32) {
        if resp.sdp().is_some() {
            self.settling.described_pracks.insert((tag_of(resp), cseq));
        }
    }

    /// Caller: the PRACK `cseq` on the early dialog `tag` drew a 2xx.
    pub(super) fn prack_answered(&mut self, tag: &str, cseq: u32) {
        if self.settling.described_pracks.remove(&(tag.to_string(), cseq)) {
            self.settling.settled.insert(tag.to_string());
        }
    }

    /// Caller: whether an UPDATE on the early dialog `tag` may carry an offer:
    /// a reliable provisional of that dialog carried a description and its
    /// PRACK drew a 2xx, so neither side holds an offer unanswered (RFC 3311
    /// §5.1).
    pub(super) fn early_update_may_offer(&self, tag: &str) -> bool {
        self.settling.settled.contains(tag)
    }

    /// Caller: whether an UPDATE on the early dialog `tag` may carry an offer
    /// by the letter of RFC 3311 §5.1: a reliable provisional of that dialog
    /// answered the INVITE's offer, or carried an offer the PRACK sent has
    /// answered; that PRACK's 2xx is not awaited.
    pub(super) fn early_update_may_offer_eagerly(&self, tag: &str) -> bool {
        self.settling.answered_early.contains(tag)
            || self.settling.described_pracks.iter().any(|(t, _)| t == tag)
            || self.early_update_may_offer(tag)
    }

    /// Caller: the reliable provisional `resp` arrived; when the INVITE made
    /// the offer and `resp` carries a description, it is the answer.
    pub(super) fn reliable_heard(&mut self, resp: &SipResponse) {
        if self.invite_offered && resp.sdp().is_some() {
            self.settling.answered_early.insert(tag_of(resp));
        }
    }

    /// Caller: whether the PRACK to the reliable provisional `resp` answers
    /// its offer. Once per early dialog.
    pub(super) fn prack_answers(&mut self, resp: &SipResponse) -> bool {
        !self.invite_offered && resp.sdp().is_some() && self.early.insert(tag_of(resp))
    }

    /// Caller: whether the ACK to the 2xx `resp` answers its offer.
    pub(super) fn ack_answers(&self, resp: &SipResponse) -> bool {
        !self.invite_offered && resp.sdp().is_some() && !self.early.contains(&tag_of(resp))
    }

    /// Callee: whether a provisional on the early dialog `tag` carries a
    /// description. With the offer in the INVITE, `wanted` decides; without,
    /// only the dialog's first reliable one does, and it is the offer.
    pub(super) fn provisional_carries(
        &mut self,
        invite_offered: bool,
        tag: &str,
        reliable: bool,
        wanted: bool,
    ) -> bool {
        if invite_offered {
            if reliable && wanted {
                self.settling.answered.insert(tag.to_string());
            }
            return wanted;
        }
        reliable && self.early.insert(tag.to_string())
    }

    /// Callee: whether the 2xx on the dialog `tag` carries a description: the
    /// answer to the INVITE's offer, unless a bare callee's reliable provisional
    /// there gave it, or the offer no reliable provisional of that dialog made.
    pub(super) fn final_carries(&self, invite_offered: bool, tag: &str) -> bool {
        match invite_offered {
            true => !(self.bare_final && self.settling.answered.contains(tag)),
            false => !self.early.contains(tag),
        }
    }
}

/// The callee's tag a response names: its early dialog.
fn tag_of(resp: &SipResponse) -> String {
    resp.to().tag().unwrap_or_default().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delayed_offer_rides_one_reliable_provisional_per_dialog() {
        let mut o = Offers::default();
        assert!(!o.provisional_carries(false, "a", false, true), "unreliable carries none");
        assert!(o.provisional_carries(false, "a", true, false), "first reliable is the offer");
        assert!(!o.provisional_carries(false, "a", true, true), "a later one carries none");
        assert!(o.provisional_carries(false, "b", true, false), "each dialog its own");
        assert!(!o.final_carries(false, "a"));
        assert!(o.final_carries(false, "c"), "a dialog with no early offer: the 2xx offers");
    }

    #[test]
    fn an_early_update_may_offer_on_a_dialog_whose_described_prack_was_answered() {
        let mut o = Offers::default();
        o.settling.described_pracks.insert(("a".to_string(), 2));
        assert!(!o.early_update_may_offer("a"), "PRACK unanswered");
        o.prack_answered("b", 2);
        assert!(!o.early_update_may_offer("a"), "another fork's PRACK at the same CSeq");
        o.prack_answered("a", 2);
        assert!(o.early_update_may_offer("a"));
        assert!(!o.early_update_may_offer("b"), "each dialog its own");
    }

    /// Eagerly, the UPDATE may offer on the provisional that answered the
    /// INVITE's offer, or once the PRACK answering the provisional's offer
    /// left; each dialog its own.
    #[test]
    fn an_eager_early_update_awaits_no_prack_2xx() {
        let mut o = Offers { invite_offered: true, ..Offers::default() };
        o.settling.answered_early.insert("a".to_string());
        assert!(o.early_update_may_offer_eagerly("a"));
        assert!(!o.early_update_may_offer("a"), "the strict reading awaits the PRACK's 2xx");
        assert!(!o.early_update_may_offer_eagerly("b"));
        let mut delayed = Offers::default();
        assert!(!delayed.early_update_may_offer_eagerly("a"), "the PRACK has not left");
        delayed.settling.described_pracks.insert(("a".to_string(), 2));
        assert!(delayed.early_update_may_offer_eagerly("a"));
    }

    #[test]
    fn an_offer_in_the_invite_leaves_the_draw_alone() {
        let mut o = Offers::default();
        assert!(o.provisional_carries(true, "a", false, true));
        assert!(!o.provisional_carries(true, "a", true, false));
        assert!(o.final_carries(true, "a"));
    }

    #[test]
    fn a_bare_callee_states_no_answer_in_a_2xx_its_reliable_provisional_gave() {
        let mut o = Offers::new(true);
        assert!(o.provisional_carries(true, "a", true, true));
        assert!(o.provisional_carries(true, "b", false, true), "unreliable: early media");
        assert!(!o.final_carries(true, "a"));
        assert!(o.final_carries(true, "b"), "only a reliable provisional binds the answer");
        assert!(o.final_carries(true, "c"));
        let mut repeats = Offers::default();
        repeats.provisional_carries(true, "a", true, true);
        assert!(repeats.final_carries(true, "a"), "a callee not drawn bare repeats it");
    }
}
