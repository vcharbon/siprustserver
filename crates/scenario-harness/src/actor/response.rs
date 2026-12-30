//! The reactive response fold — everything an inbound response drives on a
//! caller: the establishing-INVITE flow (provisional/PRACK, answer, §22.2 auth
//! retry, failure), fork late-2xx handling, re-INVITE/UPDATE 2xx + 491 glare
//! completion, and obligation-closing for sent in-dialog requests. Inbound
//! REQUESTS do NOT fold here — see [`super::react`].

use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;

use sip_message::generators::InDialogMethod;
use sip_message::SipResponse;

use super::endpoint::{SUBFLOW_EARLY, SUBFLOW_REFER, SUBFLOW_RENEG};
use super::held_acks::HeldAck;
use super::ledger::{ObligationKey, ObligationKind};
use super::offer_rounds::Round;
use super::reneg_done::{complete_originated_reinvite, refused_reneg};
use super::runner::ActorState;
use super::session::DialogKey;
use super::state::{Observation, SubflowState};
use super::{Dwell, GoalStep};
use crate::agent::InviteResponseFate;
use crate::{ClientInvite, StepError};

/// A provisional on the caller's establishing INVITE: anchor/feed the first
/// over-100, and PRACK a reliable one exactly once per `(fork tag, RSeq)` — a
/// retransmitted 183 is not double-PRACKed, while a FORKED 183 (distinct
/// To-tag, RFC 3261 §12.1.2) gets its OWN PRACK on its own early dialog. The
/// PRACK opens an "awaiting 200" ledger obligation the settle barrier holds on.
async fn absorb_establishing_provisional(
    st: &mut ActorState<'_>,
    inv: &mut ClientInvite,
    resp: &SipResponse,
    status: u16,
    now: Instant,
) -> Result<(), StepError> {
    st.scope.set_early(inv.cancel_handle()); // any provisional lets teardown CANCEL (§9.1)
                                             // A 100 Trying is transaction plumbing, not an early dialog.
    if status <= 100 {
        return Ok(());
    }
    st.obs.record(Observation::LegEarly { leg: st.role }, now);
    if !st.saw_provisional {
        st.saw_provisional = true;
        st.ctx.anchor(&st.agent, "firstProvisional", resp);
        // The abandon body's `time_to_180` (default NONE on every other body).
        st.feed.on_provisional.stamp(st.ctx);
        if st.feed.ringing_gate {
            st.ctx.mark_ringing(true);
        }
    }
    if let Some(rseq) = reliable_rseq(resp) {
        let fork = resp.to().tag().map(str::to_owned).unwrap_or_default();
        if st.pracked_rseqs.insert((fork.to_string(), rseq)) {
            st.offers.reliable_heard(resp);
            let answer = st.offers.prack_answers(resp).then(|| delayed_answer(st, resp));
            if st.holds.answers.own_prack != super::answers::Hold::Now {
                super::held_pracks::hold(st, resp.clone(), answer);
                return Ok(());
            }
            let (_txn, req) = inv.try_prack_carrying(resp, answer).await?;
            st.offers.prack_sent(resp, req.cseq().seq());
            st.obs.record(
                Observation::RequestSent {
                    key: ObligationKey::on_dialog(
                        st.role,
                        ObligationKind::Prack,
                        req.cseq().seq(),
                        req.to().tag().unwrap_or_default(),
                    ),
                    detail: "prack awaiting 200".to_string(),
                },
                now,
            );
            // C5: the reliable early dialog is now established AND PRACKed —
            // the observed fact an early UPDATE (RFC 3311 §5.1) gates on (a
            // real post-183 signal, unlike `LegPhase::Early` which holds
            // pre-183).
            st.obs.record(
                Observation::Subflow {
                    leg: st.role,
                    name: SUBFLOW_EARLY,
                    to: SubflowState::Answered,
                },
                now,
            );
        }
    }
    Ok(())
}

/// A non-2xx final on the caller's establishing INVITE. Returns `true` when a §22.2 authenticated
/// resend consumed the challenge (caller re-parks the INVITE); otherwise records the terminal. A
/// final the call accepts ([`ActorState::accepts`](super::runner::ActorState)) ends the call: it is
/// recorded as the accepted ending and — unless the next pending goal is a RECEPTION goal, which
/// then owns the final — the remaining goals are dropped. Any other final, with a non-reception
/// goal pending, surfaces as the incidental establishment failure `WrongStatus{expected:
/// <180|183>}`, never a 32 s barrier timeout.
async fn absorb_establishing_failure(
    st: &mut ActorState<'_>,
    inv: &mut ClientInvite,
    resp: &SipResponse,
    status: u16,
    now: Instant,
) -> Result<bool, StepError> {
    // RFC 3261 §22.2 authenticated retry: `absorb_response` already ACKed the
    // challenge (§17.1.1.3), so this goes straight to asking the responder for
    // a credential and resending ONCE (bumped CSeq, fresh branch). A second
    // challenge has `auth_retries_left == 0` and classifies as a plain
    // `status_401/407` deviation — never an unbounded loop.
    if matches!(status, 401 | 407) && st.auth_retries_left > 0 {
        if let Some(responder) = st.challenge_responder.clone() {
            if inv.ack_and_resend_with_auth(resp, responder.as_ref()).await? {
                st.auth_retries_left -= 1;
                // The retried transaction has drawn no provisional yet.
                st.scope.clear_early();
                return Ok(true);
            }
            // Responder DECLINED — surface the challenge as a plain deviation
            // (status_401/407), exactly as with no responder.
        }
    }
    st.obs.record(
        Observation::LegFinal { leg: st.role, status, reason: resp.reason().to_string() },
        now,
    );
    st.obs.record(Observation::LegTerminated { leg: st.role }, now);
    st.scope.mark_terminated();
    if super::clean_end::end_cleanly(st, super::clean_end::Ending::InviteFinal(status), now) {
        return Ok(false);
    }
    let reception_pending = st.goals.next_step().is_some_and(GoalStep::is_reception);
    if st.accepts.accepts_final(status) {
        st.obs.record(Observation::AcceptedEnding, now);
        if !reception_pending {
            st.goals.abandon();
        }
        return Ok(false);
    }
    if st.goals.has_pending() && !reception_pending {
        st.failed_goal = st.invite_goal;
        return Err(StepError::WrongStatus {
            who: st.role.to_string(),
            expected: st.expected_provisional,
            got: status,
            reason: resp.reason().to_string(),
        });
    }
    Ok(false)
}

/// Record `resp` when it repeats a final this leg already took: a 2xx re-sent
/// while this leg holds its ACK (RFC 3261 §13.3.1.4: the answerer re-passes
/// its 2xx until the ACK arrives), or a withheld final's repeat. Absorbed
/// above the response log: the held ACK is the one answer (§13.2.2.4), and a
/// duplicate fact in the log would be consumed by a later expectation on the
/// same transaction.
fn held_final_retransmitted(st: &ActorState<'_>, resp: &SipResponse, now: Instant) -> bool {
    let held_ack = (200..300).contains(&resp.status())
        && resp.cseq().method() == "INVITE"
        && st.held_acks.iter().any(|h| h.cseq == resp.cseq().seq());
    if !held_ack && !withheld_final_retransmitted(st, resp) {
        return false;
    }
    st.obs.record(
        Observation::HeldFinalRetransmitted {
            leg: st.role,
            status: resp.status(),
            cseq_method: resp.cseq().method().as_str().to_string(),
            cseq: resp.cseq().seq(),
        },
        now,
    );
    true
}

/// Take `resp` when it is a late 2xx from a losing fork (RFC 3261 §13.2.2.4):
/// it echoes the establishing INVITE's CSeq under a To tag other than the
/// confirmed dialog's, a dialog this caller never chose. It is ACKed on its
/// own fork dialog, then that fork is ended by a BYE whose `ForkBye`
/// obligation its 200 closes without ending this leg. A re-INVITE's 2xx
/// always carries the confirmed tag, so this is checked before it.
async fn losing_fork_2xx(
    st: &mut ActorState<'_>,
    resp: &SipResponse,
    now: Instant,
) -> Result<bool, StepError> {
    let is_losing_fork = (200..300).contains(&resp.status())
        && st.dialogs.won_invite.as_ref().is_some_and(|inv| inv.invite_cseq() == resp.cseq().seq())
        && st
            .dialogs
            .confirmed
            .as_ref()
            .zip(resp.to().tag().as_ref())
            .is_some_and(|(d, t)| d.remote_tag() != *t);
    if !is_losing_fork {
        return Ok(false);
    }
    if let Some(inv) = st.dialogs.won_invite.as_ref() {
        let mut fork = inv.fork_dialog(&st.agent, resp);
        let answer = st.offers.ack_answers(resp).then(|| delayed_answer(st, resp));
        let body = answer.as_ref().map(|(ct, b)| (ct.as_str(), b.clone()));
        fork.try_ack_carrying(resp.cseq().seq(), body, &[]).await?;
        let _bye = fork.send_request(InDialogMethod::Bye).try_send().await?;
        st.obs.record(
            Observation::RequestSent {
                key: ObligationKey::new(st.role, ObligationKind::ForkBye, fork.local_cseq()),
                detail: "losing-fork hangup awaiting 200".to_string(),
            },
            now,
        );
    }
    Ok(true)
}

/// Take `resp` when it is a 491 to an UPDATE this leg originated (RFC 3311
/// §5.2): its `Update` obligation closes, as an UPDATE takes no ACK, and the
/// UPDATE is retried after the back-off, the dialog owner's longer (§14.1),
/// unless the leg's automatics suppress the retry.
fn update_491(st: &mut ActorState<'_>, resp: &SipResponse, now: Instant) -> bool {
    if resp.cseq().method() != "UPDATE"
        || resp.status() != 491
        || !st.rounds.close(&rode(resp), Round::Update, resp.cseq().seq())
    {
        return false;
    }
    st.obs.record(
        Observation::ResponseObserved {
            key: ObligationKey::on_dialog(
                st.role,
                ObligationKind::Update,
                resp.cseq().seq(),
                resp.to().tag().unwrap_or_default(),
            ),
        },
        now,
    );
    if st.automatics.suppress_491_retry {
        refused_reneg(st, resp, now);
    } else {
        let dwell =
            if st.originates { Duration::from_millis(2500) } else { Duration::from_millis(1000) };
        st.update_retry = Some(Box::new((st.dwell(Dwell::Retry, dwell), rode(resp))));
    }
    true
}

/// Folds one inbound response into the caller's state. Under the ringing gate,
/// an INVITE answered without ever ringing is a lost non-PRACK 18x: best-effort,
/// counted into the cross-call gate (`mark_ringing(false)`), never a per-call
/// failure.
pub(super) async fn react_response(
    st: &mut ActorState<'_>,
    resp: SipResponse,
) -> Result<(), StepError> {
    let now = Instant::now();
    if super::side_acts::answered(st, &resp).await? {
        return Ok(());
    }
    if held_final_retransmitted(st, &resp, now) {
        return Ok(());
    }
    super::facts::record_response_fact(st, &resp, now);
    // A response to our still-pending caller INVITE drives the establish flow —
    // but ONLY a response whose CSeq method is INVITE. A PRACK's 200 (or any
    // other in-dialog final) sharing the early dialog must NOT be fed to the
    // INVITE transaction (`absorb_response` would misread a PRACK 200 as the
    // INVITE being answered); it falls through to the obligation-closing path.
    if resp.cseq().method() == "INVITE" {
        if resp.status() >= 200 {
            super::held_pracks::before_final(st, &resp).await?;
        }
        if let Some(mut inv) = st.dialogs.pending_invite.take() {
            match inv.absorb_response(&resp).await? {
                InviteResponseFate::Provisional { status } => {
                    absorb_establishing_provisional(st, &mut inv, &resp, status, now).await?;
                    st.dialogs.pending_invite = Some(inv);
                }
                InviteResponseFate::Answered => {
                    super::lost_provisional::note_final(st, now);
                    st.ctx.anchor(&st.agent, "answer", &resp);
                    if st.feed.ringing_gate && !st.saw_provisional {
                        st.ctx.mark_ringing(false);
                    }
                    st.feed.on_answer_rx.stamp(st.ctx);
                    // ACK the 2xx and register the confirmed dialog with NO await
                    // between (the drop-safety rule).
                    inv.hold_ack(st.ctx.stop()).await;
                    let (mut dialog, ack_sent) = if st.ack_withheld_for(0) {
                        st.dialogs.unacked = Some(Box::new(resp.clone()));
                        (inv.confirmed_unacked(), Ok(()))
                    } else {
                        let answer =
                            st.offers.ack_answers(&resp).then(|| delayed_answer(st, &resp));
                        let (ct, body) = answer.unzip();
                        inv.ack_typed_reporting(ct.as_deref(), &body.unwrap_or_default(), &[]).await
                    };
                    // Dialog-formation point: attach this leg's shared CSeq counter
                    // BEFORE the scope-refresh clone, so both share ONE step counter
                    // (ADR-0024 §6 — the teardown BYE never re-consumes an op).
                    dialog.set_shared_cseq_dev(st.cseq_dev.clone());
                    st.dialogs.confirmed = Some(dialog.clone());
                    st.scope.set_confirmed(dialog);
                    st.obs.record(Observation::LegConfirmed { leg: st.role }, now);
                    // Keep the fork seed: a losing fork's late 2xx is ACK+BYE'd (§13.2.2.4).
                    st.dialogs.won_invite = Some(Box::new(inv.into_won()));
                    ack_sent?;
                }
                InviteResponseFate::Failed { status } => {
                    super::lost_provisional::note_final(st, now);
                    if absorb_establishing_failure(st, &mut inv, &resp, status, now).await? {
                        // §22.2 authenticated resend — the retried INVITE is a
                        // fresh pending transaction, parked back.
                        st.dialogs.pending_invite = Some(inv);
                    }
                }
            }
            return Ok(());
        }
        // A NON-2xx final to a re-INVITE WE originated (C4/S5 glare): a `491
        // Request Pending` (§14.1) the peer sent because it had its OWN re-INVITE
        // outstanding when ours arrived. Hop-ACK it (§17.1.1.3 — `recv_any` does
        // not), CLOSE its ReInvite obligation (so a 491'd re-INVITE leaves no
        // open obligation), and schedule a RETRY after the §14.1 owner/non-owner
        // dwell (the dialog owner — the caller — backs off longer, so the two
        // retries no longer collide).
        if resp.cseq().method() == "INVITE"
            && (300..700).contains(&resp.status())
            && st.rounds.close(&rode(&resp), Round::Reinvite, resp.cseq().seq())
        {
            if let Some(txn) = st.sent_reinvite_txns.remove(&resp.cseq().seq()) {
                txn.ack_non_2xx(&resp).await?;
            }
            st.reinvite_ordinals.remove(&resp.cseq().seq());
            st.obs.record(
                Observation::ResponseObserved {
                    key: ObligationKey::on_dialog(
                        st.role,
                        ObligationKind::ReInvite,
                        resp.cseq().seq(),
                        resp.to().tag().unwrap_or_default(),
                    ),
                },
                now,
            );
            let retried = !super::refused_dialog::end_refused_dialog(st, &resp, now)
                && super::originate::schedule_reinvite_retry(st, &resp);
            if !retried {
                refused_reneg(st, &resp, now);
            }
            return Ok(());
        }
        if losing_fork_2xx(st, &resp, now).await? {
            return Ok(());
        }
        // A 2xx to an in-dialog INVITE with NO pending initial INVITE: this
        // caller's own re-INVITE. ACK it IDEMPOTENTLY, re-derived from the
        // confirmed dialog + `resp.cseq`, NEVER gated on a one-shot a
        // lost-datagram interleaving could strand (mirrors the mux's
        // `(Call-ID, CSeq)` re-ACK). The body follows
        // the round's offer/answer state ([`delayed_offer_answer`]).
        // Every such 2xx the reactor is handed is ACKed (or scheduled, under a
        // declared hold); the completion bookkeeping happens ONCE, keyed on the
        // CSeq of a re-INVITE THIS leg originated.
        if (200..300).contains(&resp.status()) && st.dialogs.confirmed.is_some() {
            let cseq = resp.cseq().seq();
            let default = if st.reinvite_ack_bodies.contains_key(&cseq) {
                None
            } else {
                delayed_offer_answer(st, &resp)
            };
            let sdp = resolve_ack_body(
                &mut st.reinvite_ack_bodies,
                st.goals.next_step(),
                default.as_deref(),
                cseq,
            );
            // A declared delayed automatic scoped to THIS transaction holds the
            // ACK: schedule it on the reactor's own arm — the goal cursor keeps
            // running, so the actor's traffic DURING the hold (the deviation's
            // point) is not serialized behind it.
            let ended = st.obs.with_snapshot(|s| s.leg_hung_up(st.role));
            if !ended && st.rounds.is_open(&rode(&resp), Round::Reinvite, cseq) {
                if let Some(delay) =
                    st.reinvite_ordinals.get(&cseq).copied().and_then(|o| st.ack_hold_for(o))
                {
                    st.held_acks.push(HeldAck { at: st.dwell(Dwell::HeldAck, delay), cseq, sdp });
                    return Ok(());
                }
            }
            if let Some(dialog) = st.dialogs.confirmed.as_mut() {
                dialog.try_ack_for(cseq, sdp.as_deref()).await?;
            }
            complete_originated_reinvite(st, cseq, now);
            return Ok(());
        }
    }

    if update_491(st, &resp, now) {
        return Ok(());
    }

    // Otherwise it is a final to one of our sent in-dialog requests (our BYE's
    // 200, our REFER's 202, our NOTIFY's 200, our PRACK's 200, …) — close the
    // obligation it opened and stamp the declared feed for the flow-advancing ones.
    if let Some(kind) = ObligationKind::from_cseq_method(resp.cseq().method().as_str()) {
        // The 200 to a LOSING-FORK BYE (C1/E3): same CSeq method (and possibly
        // the same CSeq number — fork spaces are independent, §12.2.1.1) as the
        // main BYE, but its To-tag echoes the LOSING fork's, not the confirmed
        // (winner) dialog's. It closes the `ForkBye` obligation WITHOUT
        // terminating this leg — the winning dialog lives on.
        let fork_teardown = kind == ObligationKind::Bye
            && st
                .dialogs
                .confirmed
                .as_ref()
                .zip(resp.to().tag().as_ref())
                .is_some_and(|(d, t)| d.remote_tag() != *t);
        let kind = if fork_teardown { ObligationKind::ForkBye } else { kind };
        let tag = resp.to().tag().unwrap_or_default();
        let key = ObligationKey::on_dialog(st.role, kind, resp.cseq().seq(), tag);
        st.obs.record(Observation::ResponseObserved { key }, now);
        super::side_acts::probe_answered(st, &resp)?;
        if kind != ObligationKind::ForkBye {
            super::refused_dialog::end_refused_dialog(st, &resp, now);
        }
        if kind == ObligationKind::Update && resp.status() >= 300 {
            st.rounds.close(&rode(&resp), Round::Update, resp.cseq().seq());
            refused_reneg(st, &resp, now);
        }
        if (200..300).contains(&resp.status()) {
            match kind {
                ObligationKind::Bye => {
                    st.obs.record(Observation::LegTerminated { leg: st.role }, now);
                    st.scope.mark_terminated();
                    st.feed.on_bye_ok.stamp(st.ctx);
                }
                ObligationKind::Refer => {
                    st.obs.record(
                        Observation::Subflow {
                            leg: st.role,
                            name: SUBFLOW_REFER,
                            to: SubflowState::Answered,
                        },
                        now,
                    );
                    st.feed.on_refer_accepted.stamp(st.ctx);
                }
                // The 200 to our PRACK — the 100rel flows' `pracked` /
                // `time_to_prack_200` (the reliable provisional is acknowledged).
                ObligationKind::Prack => {
                    st.offers.prack_answered(tag, resp.cseq().seq());
                    st.feed.on_prack_ok.stamp(st.ctx);
                }
                // The 200 to our in-dialog UPDATE — the `prack_update` flow's
                // `updated` / `time_to_update_200` (no ACK; the 200 completes it).
                // Advance the caller's `reneg` sub-flow so the teardown barrier
                // holds before the BYE.
                ObligationKind::Update => {
                    st.rounds.close(&rode(&resp), Round::Update, resp.cseq().seq());
                    st.obs.record(
                        Observation::Subflow {
                            leg: st.role,
                            name: SUBFLOW_RENEG,
                            to: SubflowState::Confirmed,
                        },
                        now,
                    );
                    // Count the completed renegotiation uniformly with a
                    // re-INVITE (C6/S6), so a glare barrier can gate on
                    // `reneg_count` regardless of the offer's method.
                    st.obs.record(
                        Observation::RenegCompleted {
                            leg: st.role,
                            dialog: (
                                resp.from().tag().unwrap_or_default().to_string(),
                                resp.to().tag().unwrap_or_default().to_string(),
                            ),
                            cseq: resp.cseq().seq(),
                        },
                        now,
                    );
                    st.feed.on_update_ok.stamp(st.ctx);
                }
                // The 200 to our OPTIONS keepalive ping: the first stamps the
                // `keepalive_ack` feed, once.
                ObligationKind::InDialog
                    if resp.cseq().method().as_str() == "OPTIONS" && !st.saw_options_200 =>
                {
                    st.saw_options_200 = true;
                    st.feed.on_options_ok.stamp(st.ctx);
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// The answer the ACK to an in-dialog INVITE 2xx owes (RFC 3261 §13.2.2.4):
/// `Some` only in the delayed-offer form, our re-INVITE bodyless and the 2xx
/// carrying the offer (RFC 3264 §4); `None`, a bodyless ACK, when our re-INVITE
/// offered (§13.2.1). An INVITE whose transaction is no longer retained (a
/// re-surfaced 2xx) reads as the offer-in-INVITE form; the per-CSeq cache
/// re-emits the first ACK's body.
fn delayed_offer_answer(st: &mut ActorState<'_>, resp: &SipResponse) -> Option<String> {
    let we_offered = st
        .sent_reinvite_txns
        .get(&resp.cseq().seq())
        .and_then(|txn| txn.sent_invite())
        .is_none_or(|req| req.sdp().is_some());
    let offer = resp.sdp().filter(|_| !we_offered)?;
    Some(st.answer_to(DialogKey::of_message(resp.from().tag(), resp.to().tag()), Some(offer)))
}

/// The body of the ACK to an in-dialog INVITE 2xx: the pending
/// `ExpectResponse`'s `ack_body` override, else `default` (the answer the round
/// owes, `None` for a bodyless ACK) — resolved ONCE per CSeq and cached, so the
/// ACK to a re-surfaced 2xx is byte-identical (RFC 3261 §13.2.2.4) even after
/// the goal cursor advanced past the override-carrying goal.
pub(super) fn resolve_ack_body(
    cache: &mut HashMap<u32, Option<String>>,
    next_step: Option<&GoalStep>,
    default: Option<&str>,
    cseq: u32,
) -> Option<String> {
    if let Some(cached) = cache.get(&cseq) {
        return cached.clone();
    }
    let resolved = match next_step {
        Some(GoalStep::ExpectResponse { ack_body: Some(b), .. }) => {
            Some(String::from_utf8_lossy(b).into_owned())
        }
        _ => default.map(str::to_string),
    };
    cache.insert(cseq, resolved.clone());
    resolved
}

/// The answer this caller's PRACK or ACK carries to the offer a callee made
/// on its INVITE with none (RFC 3262 §5, RFC 3261 §13.2.2.4): its own
/// description, framed as it frames every one.
fn delayed_answer(st: &mut ActorState<'_>, resp: &SipResponse) -> (String, Vec<u8>) {
    let dialog = DialogKey::of_message(resp.from().tag(), resp.to().tag());
    let sdp = st.answer_to(dialog, resp.sdp());
    st.media.framing().frame(&sdp).into_body()
}

/// ACK the 2xx whose ACK a declared automatic withheld, where one is, with
/// the answer it owes (RFC 3261 §13.2.2.4).
pub(super) async fn ack_withheld_final(st: &mut ActorState<'_>) -> Result<(), StepError> {
    let Some(resp) = st.dialogs.unacked.take() else { return Ok(()) };
    let answer = st.offers.ack_answers(&resp).then(|| delayed_answer(st, &resp));
    let body = answer.as_ref().map(|(ct, b)| (ct.as_str(), b.clone()));
    match st.dialogs.confirmed.as_mut() {
        Some(dialog) => dialog.try_ack_carrying(resp.cseq().seq(), body, &[]).await,
        None => Ok(()),
    }
}

/// The dialog `resp` rode: its From and To tags.
fn rode(resp: &SipResponse) -> DialogKey {
    DialogKey::of_message(resp.from().tag(), resp.to().tag())
}

/// The `RSeq` of a reliable provisional (RFC 3262) — `Some(rseq)` iff `resp`
/// carries a parseable `RSeq` header (marking it PRACK-required), else `None`.
fn reliable_rseq(resp: &SipResponse) -> Option<u32> {
    Some(resp.header::<sip_message::header::RSeq>()?.ok()?.value())
}

/// Whether `resp` re-sends the 2xx that confirmed this leg's dialog while a
/// declared automatic withholds its ACK (RFC 3261 §13.3.1.4): absorbed, never
/// ACKed, so the answerer's own give-up ends the dialog.
fn withheld_final_retransmitted(st: &ActorState<'_>, resp: &SipResponse) -> bool {
    (200..300).contains(&resp.status())
        && resp.cseq().method() == "INVITE"
        && st.dialogs.unacked.is_some()
        && st.dialogs.won_invite.as_ref().is_some_and(|w| w.invite_cseq() == resp.cseq().seq())
        && st
            .dialogs
            .confirmed
            .as_ref()
            .zip(resp.to().tag().as_ref())
            .is_some_and(|(d, t)| d.remote_tag() == *t)
}
