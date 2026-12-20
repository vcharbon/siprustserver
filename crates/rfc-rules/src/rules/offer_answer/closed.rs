//! Every closed offer/answer round of a view, whichever messages carried it
//! (RFC 3261 §13.2.1, RFC 3262 §5, RFC 3311).

use sip_message::sniff;

use crate::wire::Msg;

use super::reading::Reading;

/// One closed offer/answer round: the indexes of its offer and its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ClosedRound {
    pub(super) offer: usize,
    pub(super) answer: usize,
}

/// Every closed offer/answer round of the view: the ones [`Reading`] reads off
/// a request's offer, a delayed offer answered in the ACK, and an offer in a
/// reliable provisional answered in the PRACK.
pub(super) fn closed_rounds(msgs: &[Msg], seen: &Reading<'_>) -> Vec<ClosedRound> {
    let requested = seen.answers.iter().map(|a| ClosedRound { offer: a.offer, answer: a.msg });
    let delayed = seen
        .delayed_acks
        .iter()
        .filter(|a| a.answered)
        .map(|a| ClosedRound { offer: a.offer, answer: a.msg });
    let early = msgs.iter().enumerate().filter_map(|(answer, m)| {
        let offer = early_offer_answered_by(msgs, answer, m)?;
        Some(ClosedRound { offer, answer })
    });
    let mut all: Vec<ClosedRound> = requested.chain(delayed).chain(early).collect();
    all.sort();
    all.dedup();
    all
}

/// The reliable provisional whose offer the PRACK `m` (at `at`) answers: the
/// one its RAck names, on its dialog, carrying a description, to an INVITE
/// that carried none (RFC 3262 §5).
fn early_offer_answered_by(msgs: &[Msg], at: usize, m: &Msg) -> Option<usize> {
    if m.repeat || !m.is_request("PRACK") || m.sdp().is_none() {
        return None;
    }
    let head = m.head.as_deref()?;
    let (rseq, cseq) = (sniff::rack_rseq(head)?, sniff::rack_cseq(head)?);
    let (a, b) = (m.from_tag.as_deref()?, m.to_tag.as_deref()?);
    let offerless = msgs.iter().any(|i| {
        i.is_request("INVITE") && i.call_id == m.call_id && i.cseq == cseq && i.sdp().is_none()
    });
    if !offerless {
        return None;
    }
    msgs[..at].iter().position(|p| {
        p.status().is_some_and(|s| (101..200).contains(&s))
            && p.cseq == cseq
            && p.cseq_method.eq_ignore_ascii_case("INVITE")
            && on_dialog(p, &m.call_id, a, b)
            && p.sdp().is_some()
            && p.head.as_deref().and_then(sniff::rseq_of) == Some(rseq)
    })
}

/// Whether `m` rides the dialog of the tags `a` and `b`, in either direction.
pub(super) fn on_dialog(m: &Msg, call: &str, a: &str, b: &str) -> bool {
    let (from, to) = (m.from_tag.as_deref(), m.to_tag.as_deref());
    m.call_id == call && ((from, to) == (Some(a), Some(b)) || (from, to) == (Some(b), Some(a)))
}
