//! The UPDATE offers of RFC 3311 §5: when an early dialog admits one (§5.1),
//! and what a UAS taking one while an offer or an UPDATE is pending answers
//! (§5.2).

use crate::rules::correlation::Parties;
use crate::rules::Obligation;
use crate::verdict::{Decision, EarlyOfferUnready, Evidence, Finding, RuleId, UpdateRefusalOwed};
use crate::wire::{Msg, WireView};

use super::reading::Reading;
use super::update_faces::{Readiness, UpdateFinal};

/// **RFC 3311 §5.1 — an UPDATE offer in an early dialog waits for the
/// INVITE's offer/answer to complete through a reliable provisional.** The
/// caller offers once a reliable provisional brought the answer to her offer,
/// or her PRACK answered the offer a reliable provisional made; the callee once
/// it took the PRACK of its reliable provisional carrying the answer, or the
/// PRACK answering its reliable offer. Before that, the two ends do not yet
/// agree on the session the UPDATE would change.
///
/// Charges the UPDATE's sender, on each UPDATE carrying a description it sends
/// on a dialog no 2xx to an INVITE confirmed at it. Where the vantage carried
/// no dialog-creating INVITE, or no body for it, the occasion is undecided.
/// The "no other unanswered offers" clauses are
/// [`NoNewOfferWhileOfferPending`](super::NoNewOfferWhileOfferPending)'s.
pub struct EarlyUpdateOfferAfterReliableAnswer;

impl Obligation for EarlyUpdateOfferAfterReliableAnswer {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = Reading::of(wire.msgs);
        let mut out = Vec::new();
        for e in &seen.early_offers {
            let msg = &wire.msgs[e.msg];
            let decision = match e.readiness {
                Readiness::Ready => Decision::Compliant,
                Readiness::Undecidable(why) => Decision::Undecidable(why),
                Readiness::Unready { caller, missing } => {
                    Decision::Violated(Evidence::EarlyOfferUnready(EarlyOfferUnready {
                        early_offer_msg: e.msg,
                        early_offer_hop: msg.hop,
                        early_offer_ts_us: msg.at_us,
                        initial_invite_msg: e.initial.unwrap_or(e.msg),
                        role: if caller { "caller" } else { "callee" }.to_string(),
                        missing: missing.to_string(),
                    }))
                }
            };
            out.push(Finding {
                rule: RuleId::EarlyUpdateOfferAfterReliableAnswer,
                emitter: e.src.to_string(),
                taker: e.dst.to_string(),
                cseq: e.cseq,
                relayed: false,
                anchor: e.msg,
                decision,
            });
        }
        out
    }
}

/// **RFC 3311 §5.2 — a UAS refuses an UPDATE offer it cannot take yet.** An
/// UPDATE that arrives before the UAS's final to a previous UPDATE on the
/// dialog draws 500; an offer while the UAS's own offer there awaits a
/// binding answer draws 491; an offer while the UAS holds an offer it took and
/// has not answered draws 500. Where the last two meet, either discharges it.
///
/// Charges the UAS, on each final it sends to an UPDATE offer it took, by what
/// was pending both when the UPDATE arrived and when the final left: a UAS
/// that settled the pending exchange first answers against a quiet dialog, and
/// no two offers cross. A final answers its UPDATE when the UAS sends it,
/// delivered or not: a copy of that UPDATE taken later is pending nothing.
/// Only a 2xx, or the one of 491 and 500 §5.2 does not demand there, breaches it:
/// any other status refuses the offer too, and a final where nothing was
/// pending is compliant. `Retry-After` is not judged. A final of the same
/// status the UAS took on another call before is a relayed one, undecided.
pub struct UpdateOfferRefusedWhileOfferPending;

impl Obligation for UpdateOfferRefusedWhileOfferPending {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = Reading::of(wire.msgs);
        let parties = Parties::of(wire.msgs);
        let mut out = Vec::new();
        for f in &seen.update_finals {
            let decision = match owed(f) {
                Some((owed, pending)) if breaches(f.status, owed) => {
                    if passed_on(wire, &parties, f.msg) {
                        Decision::Undecidable("the UAS passed on a final it took on another call")
                    } else {
                        let msg = &wire.msgs[f.msg];
                        Decision::Violated(Evidence::UpdateRefusalOwed(UpdateRefusalOwed {
                            update_final_msg: f.msg,
                            update_final_hop: msg.hop,
                            update_final_ts_us: msg.at_us,
                            answered_status: f.status,
                            owed_status: owed.first(),
                            offer_update_msg: seen.update_takes[f.take].msg,
                            pending_at_update_msg: pending,
                        }))
                    }
                }
                _ => Decision::Compliant,
            };
            out.push(charge_final(f, decision));
        }
        out
    }
}

/// The finals §5.2 admits: 500, 491, or either.
#[derive(Debug, Clone, Copy)]
struct Owed {
    /// 500: an UPDATE or a taken offer awaited the UAS's final or answer.
    server_error: bool,
    /// 491: the UAS's own offer awaited its answer.
    glare: bool,
}

impl Owed {
    /// The status named first: 500 wherever §5.2 demands it.
    fn first(self) -> u16 {
        if self.server_error {
            500
        } else {
            491
        }
    }
}

/// What §5.2 demanded of the final `f`, and the pending message that demanded
/// it; `None` where nothing was pending.
fn owed(f: &UpdateFinal<'_>) -> Option<(Owed, usize)> {
    let pending = f.still_pending;
    let server_error = pending.prior_update.or(pending.taken_offer);
    let owed = Owed { server_error: server_error.is_some(), glare: pending.own_offer.is_some() };
    Some((owed, server_error.or(pending.own_offer)?))
}

/// Whether `status` breaches what §5.2 owed: a 2xx, or 491 where only 500 was
/// owed, or 500 where only 491 was.
fn breaches(status: u16, owed: Owed) -> bool {
    match status {
        200..=299 => true,
        491 => !owed.glare,
        500 => !owed.server_error,
        _ => false,
    }
}

fn charge_final(f: &UpdateFinal<'_>, decision: Decision) -> Finding {
    Finding {
        rule: RuleId::UpdateOfferRefusedWhileOfferPending,
        emitter: f.src.to_string(),
        taker: f.dst.to_string(),
        cseq: f.cseq,
        relayed: false,
        anchor: f.msg,
        decision,
    }
}

/// Whether the UAS took a final of the same status to an UPDATE before it
/// sent the one at `mi`, on another call or, as a hop on this one, to the same
/// CSeq: the final it passes on.
fn passed_on(wire: &WireView<'_>, parties: &Parties<'_>, mi: usize) -> bool {
    let msg: &Msg = &wire.msgs[mi];
    let held = parties.held_on(&msg.call_id, &msg.src);
    wire.msgs[..mi].iter().any(|m| {
        (m.call_id != msg.call_id || m.cseq == msg.cseq)
            && m.status() == msg.status()
            && m.cseq_method.eq_ignore_ascii_case("UPDATE")
            && (m.dst == msg.src || held.contains(&m.dst.as_str()))
    })
}
