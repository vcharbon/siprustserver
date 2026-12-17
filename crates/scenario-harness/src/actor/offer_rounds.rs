//! The offer/answer rounds an endpoint has open, per dialog (RFC 3264 §4,
//! RFC 3261 §14, RFC 3311 §5). Every early dialog and the confirmed one
//! carries a session of its own (RFC 3261 §12.1.2, RFC 3311 §5.1), so a round
//! open on one dialog never glares with an offer arriving on another.

use std::collections::{HashMap, HashSet};

use super::session::DialogKey;

/// How a round carries its offer, and what closes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Round {
    /// Our re-INVITE's offer, or its request for one, until its final.
    Reinvite,
    /// Our UPDATE's offer, until its final.
    Update,
    /// Our offer in the 2xx to a bodyless INVITE, until the ACK brings the
    /// answer.
    OfferIn2xx,
    /// The peer's re-INVITE we answered 2xx, until its ACK.
    Answered,
}

impl Round {
    /// Whether the round is an offer of ours awaiting its answer: a peer offer
    /// meeting it on its dialog is refused `491` (RFC 3261 §14.2, RFC 3311
    /// §5.2).
    fn ours(self) -> bool {
        matches!(self, Round::Reinvite | Round::Update | Round::OfferIn2xx)
    }
}

/// The rounds open on each dialog, each by the CSeq of the request carrying
/// it.
#[derive(Default)]
pub(super) struct OfferRounds {
    open: HashMap<DialogKey, HashSet<(Round, u32)>>,
}

impl OfferRounds {
    /// Open `round` on `dialog`, carried by the request numbered `cseq`.
    pub(super) fn open(&mut self, dialog: DialogKey, round: Round, cseq: u32) {
        self.open.entry(dialog).or_default().insert((round, cseq));
    }

    /// Close `round` on `dialog`; whether it was open.
    pub(super) fn close(&mut self, dialog: &DialogKey, round: Round, cseq: u32) -> bool {
        self.open.get_mut(dialog).is_some_and(|rounds| rounds.remove(&(round, cseq)))
    }

    /// Whether `round` is open on `dialog`.
    pub(super) fn is_open(&self, dialog: &DialogKey, round: Round, cseq: u32) -> bool {
        self.open.get(dialog).is_some_and(|rounds| rounds.contains(&(round, cseq)))
    }

    /// Whether an offer of ours awaits its answer on `dialog`.
    pub(super) fn offer_open(&self, dialog: &DialogKey) -> bool {
        self.open.get(dialog).is_some_and(|rounds| rounds.iter().any(|(r, _)| r.ours()))
    }

    /// Whether a peer re-INVITE we answered awaits its ACK. A re-INVITE rides
    /// the confirmed dialog alone, so this asks about that one.
    pub(super) fn answered_open(&self) -> bool {
        self.open.values().flatten().any(|(r, _)| *r == Round::Answered)
    }

    /// The dialog ended: the ACKs the rounds of our 2xx await can no longer
    /// arrive.
    pub(super) fn discharge_answers(&mut self) {
        for rounds in self.open.values_mut() {
            rounds.retain(|(r, _)| !matches!(r, Round::Answered | Round::OfferIn2xx));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An offer open on one fork's early dialog leaves its sibling's free.
    #[test]
    fn an_offer_open_on_one_dialog_leaves_another_free() {
        let (f1, f2) = (DialogKey::of("a", "f1"), DialogKey::of("a", "f2"));
        let mut rounds = OfferRounds::default();
        rounds.open(f1.clone(), Round::Update, 2);
        assert!(rounds.offer_open(&f1));
        assert!(!rounds.offer_open(&f2));
        assert!(!rounds.close(&f2, Round::Update, 2), "f2 has no round numbered 2");
        assert!(rounds.close(&f1, Round::Update, 2));
        assert!(!rounds.offer_open(&f1));
    }

    /// A re-INVITE we answered is no offer of ours, until our 2xx carries one.
    #[test]
    fn an_answered_reinvite_is_no_offer_of_ours() {
        let d = DialogKey::of("a", "b");
        let mut rounds = OfferRounds::default();
        rounds.open(d.clone(), Round::Answered, 3);
        assert!(!rounds.offer_open(&d));
        assert!(rounds.answered_open());
        rounds.open(d.clone(), Round::OfferIn2xx, 3);
        assert!(rounds.offer_open(&d));
        rounds.discharge_answers();
        assert!(!rounds.offer_open(&d) && !rounds.answered_open());
    }
}
