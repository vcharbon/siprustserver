//! The reactive answer policy — dispatch whatever arrives, whenever it
//! arrives: the inbound-request answer table (re-INVITE→200+SDP, NOTIFY→200,
//! REFER→405, BYE→200+terminate, CANCEL→200+487, ACK→absorb, a request on a
//! dialog the party sent a BYE on→481) and the CANCEL automatic.
//! Response folding does NOT live here — see [`super::response`]; the initial-
//! INVITE disposition entry lives in [`super::answer`].

use tokio::time::Instant;

use super::accept_delta::try_accept_request_delta;
use super::answer::{
    answer_initial_invite, apply_disposition, arm_reject_final, discharge_on_teardown,
    respond_200_sdp,
};
use super::clean_end::Ending;
use super::endpoint::{Disposition, SUBFLOW_REALIGN};
use super::facts::{in_dialog_arrival, record_request, refused_arrival};
use super::goals::GoalStep;
use super::ledger::{ObligationKey, ObligationKind};
use super::offer_rounds::Round;
use super::response::react_response;
use super::runner::{ActorState, ParkedRequest};
use super::script::{scripted_wants_cancel, scripted_wants_in_dialog};
use super::session::DialogKey;
use super::shared_endpoint::Inbox;
use super::state::{LegPhase, Observation, SubflowState};
use crate::{Inbound, ServerTxn, StepError};

/// The CANCEL automatic's 487 half (RFC 3261 §9.2), shared by the live CANCEL
/// arm (right after its 200) and the requeue of a stale parked CANCEL (whose
/// 200 went out at park time): take the pending initial-INVITE target — a
/// disposition hold (timed / reliable / silent), the script-BOUND initial
/// INVITE, or the parked initial — answer `487 Request Terminated` on it and
/// terminate the leg. When the target was script-claimed (bound or parked),
/// the tombstone makes a later scripted step bound to it fail fast, never by
/// goal timeout. No-op when nothing is pending (the leg already answered — a
/// late CANCEL "has no effect on the call", §9.2). `record_stray: false` on the
/// accepted-delta path: the acceptance's own `AcceptedDelta` entry is the
/// record (a blessed substitution must not double-book as divergence).
/// A losing fork's late `200` still owed is never sent once the caller
/// cancelled, and the goals of a held or an answering callee, which act on the
/// dialog the CANCEL prevented, are dropped.
pub(super) async fn cancel_pending_initial(
    st: &mut ActorState<'_>,
    now: Instant,
    record_stray: bool,
) -> Result<(), StepError> {
    st.late_loser = None;
    let mut consumed: Option<&'static str> = None;
    let held = st
        .pending_answer
        .take()
        .map(|ta| ta.uas)
        .or_else(|| st.pending_prack_answer.take().map(|t| *t))
        .or_else(|| st.held_silent.take().map(|t| *t))
        .or_else(|| st.held.take().map(|t| *t))
        // A script-BOUND initial INVITE (claimed by `ExpectRequest{Initial}`,
        // provisionals already sent on the bound txn) with no scripted CANCEL
        // claim: the automatic mirrors the parked path so the peer never
        // wedges in INVITE retransmits. A bound IN-DIALOG request is not the
        // CANCEL's target and stays bound.
        .or_else(|| {
            let is_initial = st.bound.as_ref().is_some_and(|t| {
                t.request().method().as_str() == "INVITE" && t.request().to().tag().is_none()
            });
            if !is_initial {
                return None;
            }
            consumed = Some("200 + 487 on the bound INVITE");
            st.bound.take().map(|t| *t)
        })
        .or_else(|| {
            let i = st.parked.iter().position(|p| p.initial)?;
            consumed = Some("200 + 487 on the parked INVITE");
            Some(st.parked.remove(i).txn)
        });
    if let Some(mut inv) = held {
        ring_on_cancel(st, &mut inv).await?;
        if st.holds.answers.answer_on_cancel && st.unpracked.is_empty() {
            st.goals.abandon();
            return super::answer::answer_initial_invite(st, inv, None).await;
        }
        super::refusal::refusal(&mut inv, 487, &[], None).try_send().await?;
        arm_reject_final(st, &inv, 487);
        if let Some(action) = consumed {
            st.parked_initial_consumed = Some("CANCEL answered 200 + 487");
            if record_stray {
                st.obs.record(
                    Observation::ServicedStray {
                        leg: st.role,
                        method: "CANCEL".to_string(),
                        action,
                    },
                    now,
                );
            }
        }
        st.obs.record(Observation::LegTerminated { leg: st.role }, now);
        st.scope.mark_terminated();
        if matches!(st.disposition, Disposition::Held | Disposition::RingThenAnswer { .. }) {
            st.goals.abandon();
        }
    }
    Ok(())
}

/// The provisional [`super::answers::Answers::ring_on_cancel`] states, sent
/// unreliably and bodyless on the cancelled INVITE `inv`; none on an INVITE
/// requiring `100rel`, whose provisionals all go reliably (RFC 3262 §3).
async fn ring_on_cancel(st: &ActorState<'_>, inv: &mut ServerTxn) -> Result<(), StepError> {
    let Some(status) = st.holds.answers.ring_on_cancel else { return Ok(()) };
    if inv.request().requires_100rel().unwrap_or(false) {
        return Ok(());
    }
    let reason = if status == 180 { "Ringing" } else { "Session Progress" };
    inv.respond(status, reason).try_send().await?;
    Ok(())
}

/// The reactive answer policy — dispatch one inbound message. Extracted and
/// generalized from the answer table in
/// [`Agent::try_receive_tolerating_blocking`]: react to WHATEVER arrives (rather
/// than "expect X, tolerate the rest"), fold the observation, and NEVER emit a
/// bodyless 200 to an offer (RFC 3264 §5).
pub(super) async fn default_react(st: &mut ActorState<'_>, msg: Inbound) -> Result<(), StepError> {
    match msg {
        Inbound::Request(txn) => react_request(st, *txn).await,
        Inbound::Response(resp) => react_response(st, *resp).await,
    }
}

/// A request of the invite usage on a dialog this party sent a BYE on that
/// has not ended (the Mortal state) draws 481 (RFC 5407 §3.2.1, §3.2.2),
/// recorded as a refused arrival of its CSeq stream and a serviced stray, and
/// `None` is returned; the peer's BYE, the
/// ACK, a CANCEL, a PRACK and a subscription's NOTIFY pass on.
async fn refuse_in_the_mortal_state(
    st: &mut ActorState<'_>,
    mut uas: ServerTxn,
) -> Result<Option<ServerTxn>, StepError> {
    let method = uas.request().method().as_str().to_string();
    let passes = matches!(method.as_str(), "BYE" | "ACK" | "CANCEL" | "PRACK" | "NOTIFY");
    if passes || !st.agent.in_mortal_state(uas.request()) {
        return Ok(Some(uas));
    }
    super::refusal::refusal(&mut uas, 481, &[], None).try_send().await?;
    st.obs.record(refused_arrival(st.role, uas.request()), Instant::now());
    st.obs.record(
        Observation::ServicedStray { leg: st.role, method, action: "refused 481 after its BYE" },
        Instant::now(),
    );
    Ok(None)
}

async fn react_request(st: &mut ActorState<'_>, uas: ServerTxn) -> Result<(), StepError> {
    let method = uas.request().method().as_str().to_string();
    let is_initial_invite = method == "INVITE" && uas.request().to().tag().is_none();

    if method == "INVITE" && !take_invite(st, &uas) {
        return Ok(());
    }
    if is_initial_invite {
        let call_id = uas.request().call_id().to_string();
        st.obs.record(Observation::Invited { leg: st.role, call_id }, Instant::now());
        let Some(uas) = super::side_acts::new_call::take(st, uas).await? else { return Ok(()) };
        return apply_disposition(st, uas).await;
    }
    let Some(uas) = super::side_acts::new_call::in_dialog(st, uas).await? else { return Ok(()) };

    // The UA's dialog table judged the request when it was sighted (RFC 3261
    // §12.2.2): one on no dialog or an ended one draws 481, one whose CSeq
    // goes backwards 500, whatever a script expects; a CSeq skip is taken.
    // The verdict stays recorded, so it still fails the run unless opted in.
    if method != "ACK" {
        if let Some((code, reason)) =
            st.agent.dialog_verdict(uas.request()).and_then(|v| v.kind.refusal())
        {
            let mut uas = uas;
            uas.respond(code, reason).try_send().await?;
            st.obs.record(refused_arrival(st.role, uas.request()), Instant::now());
            st.obs.record(
                Observation::ServicedStray {
                    leg: st.role,
                    method,
                    action: if code == 481 {
                        "refused 481 by the dialog table"
                    } else {
                        "refused 500 by the dialog table"
                    },
                },
                Instant::now(),
            );
            return Ok(());
        }
    }

    let Some(uas) = refuse_in_the_mortal_state(st, uas).await? else { return Ok(()) };

    if method != "ACK" && method != "CANCEL" {
        record_request(st, uas.request());
    }

    // Scripted CANCEL park-or-react (ADR-0024): the CANCEL hop's `200` stays
    // a stack automatic, but the CANCEL itself PARKS when a remaining
    // `ExpectRequest{Cancel}` claims it — the script sequences the 487 on the
    // bound INVITE. The expectation always wins over the automatic; without
    // one, the automatic (200 + 487) fires in `react_in_dialog_request`
    // below. A retransmit is absorbed by its 200 alone — one parks at most.
    if matches!(st.disposition, Disposition::Scripted)
        && method == "CANCEL"
        && scripted_wants_cancel(st)
    {
        let mut uas = uas;
        uas.respond(200, "OK").try_send().await?;
        if !st.parked.iter().any(|p| p.txn.request().method().as_str() == "CANCEL") {
            st.parked.push(ParkedRequest { txn: uas, initial: false });
        }
        return Ok(());
    }

    // A Scripted actor's in-dialog park-or-react (ACK stays a stack automatic,
    // never parked; CANCEL parks only via its dedicated claim above): a request
    // a remaining `ExpectRequest` matches waits for the script; an unclaimed
    // one is offered to the plan's accepted-delta policy (ADR-0024 §6) and,
    // not accepted, falls through to the reactive core, recorded as a serviced
    // stray so divergence is never silent.
    if matches!(st.disposition, Disposition::Scripted) && method != "ACK" {
        let now = Instant::now();
        if method != "CANCEL" && scripted_wants_in_dialog(st, &method) {
            st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
            st.parked.push(ParkedRequest { txn: uas, initial: false });
            return Ok(());
        }
        let Some(uas) = try_accept_request_delta(st, uas).await? else {
            return Ok(());
        };
        // The unclaimed CANCEL keeps its dedicated automatic (200 + 487 in the
        // reactive core) — never a plain stray record.
        if method != "CANCEL" {
            st.obs.record(
                Observation::ServicedStray {
                    leg: st.role,
                    method: method.clone(),
                    action: "auto-reacted",
                },
                now,
            );
        }
        return react_in_dialog_request(st, uas).await;
    }
    react_in_dialog_request(st, uas).await
}

/// Whether `uas` is an INVITE this actor has not taken yet, noting it taken.
/// A copy of one it took — the same server transaction by its top Via (RFC
/// 3261 §17.2.3) and the same request by its Call-ID, From-tag and CSeq,
/// whatever a proxy stamped below the top Via — is a retransmission its
/// transaction absorbs (§17.2.1; RFC 6026 §7.1 once answered 2xx), never a
/// second call or a second offer to answer.
fn take_invite(st: &mut ActorState<'_>, uas: &ServerTxn) -> bool {
    let req = uas.request();
    let via = req.top_via();
    let (host, port) = via.sent_by().pair();
    let (branch, from_tag) =
        (via.branch().unwrap_or_default(), req.from().tag().unwrap_or_default());
    let key = format!("{branch} {host}:{port} {} {from_tag} {}", req.call_id(), req.cseq().seq());
    branch.is_empty() || st.taken_invites.insert(key)
}

/// The reactive in-dialog answer table — shared by the live dispatch and the
/// requeue-on-advance auto-react (a re-recorded `InDialogRequest` observation
/// is idempotent, so re-entry for a previously parked request is harmless).
/// A request requiring an extension this UA does not implement is refused 420
/// (RFC 3261 §8.2.2.3), one whose body it cannot process 415 (§8.2.3), an ACK
/// or CANCEL aside. A BYE ending the dialog sends the
/// held PRACKs of sibling forks' reliable provisionals (RFC 3262 §4).
pub(super) async fn react_in_dialog_request(
    st: &mut ActorState<'_>,
    mut uas: ServerTxn,
) -> Result<(), StepError> {
    let method = uas.request().method().as_str().to_string();
    let cseq = uas.request().cseq().seq();
    let now = Instant::now();

    if !matches!(method.as_str(), "ACK" | "CANCEL") {
        if let Some(unknown) = super::extensions::unsupported_required(uas.request()) {
            super::refusal::refusal(&mut uas, 420, &[("Unsupported", &unknown)], None)
                .try_send()
                .await?;
            if method == "INVITE" {
                arm_reject_final(st, &uas, 420);
            }
            st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
            return Ok(());
        }
        if let Some((name, value)) = super::media_types::refusal_of(uas.request()) {
            super::refusal::refusal(&mut uas, 415, &[(name, value)], None).try_send().await?;
            if method == "INVITE" {
                arm_reject_final(st, &uas, 415);
            }
            st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
            return Ok(());
        }
    }

    match method.as_str() {
        // An ACK completes a transaction — absorbed, never answered. It confirms
        // our UAS dialog (the peer ACKed our 2xx) and closes the matching
        // answered-awaiting-ACK obligation (the ACK's CSeq equals the INVITE's,
        // §13.2.2.4 — closing a never-opened key is a harmless no-op).
        "ACK" => {
            // An ACK that FOLLOWS a non-2xx reject (this leg already Terminated)
            // just completes that transaction on the wire — absorb it without
            // confirming the leg or stamping the `ack` anchor (that anchor is the
            // winning leg's; the rejected b-leg's reject-ACK must not claim it).
            // It DOES close whichever acknowledgement obligation it satisfies
            // (a reject-final's hop-ACK that surfaced unclaimed, or a recovered
            // answer-ACK landing after the leg was BYE-terminated) — closing a
            // never-opened key is a harmless no-op.
            let already_terminated =
                st.obs.with_snapshot(|s| s.leg(st.role).phase() == LegPhase::Terminated);
            let answered = ObligationKey::on_dialog(
                st.role,
                ObligationKind::ReInvite,
                cseq,
                uas.request().to().tag().unwrap_or_default(),
            );
            if already_terminated {
                st.obs.record(
                    Observation::ResponseObserved {
                        key: ObligationKey::new(st.role, ObligationKind::RejectFinal, cseq),
                    },
                    now,
                );
                st.obs.record(Observation::ResponseObserved { key: answered }, now);
                st.pending_reject_acks.retain(|p| p.key.cseq != cseq);
                return Ok(());
            }
            st.obs.record(Observation::ResponseObserved { key: answered }, now);
            let rode = DialogKey::of_message(uas.request().from().tag(), uas.request().to().tag());
            st.rounds.close(&rode, Round::OfferIn2xx, cseq);
            if st.rounds.close(&rode, Round::Answered, cseq) {
                // The ACK to a realign re-INVITE we answered — the sub-flow the
                // refer `merged` barrier conjuncts over is confirmed.
                st.obs.record(
                    Observation::Subflow {
                        leg: st.role,
                        name: SUBFLOW_REALIGN,
                        to: SubflowState::Confirmed,
                    },
                    now,
                );
            } else {
                st.obs.record(Observation::LegConfirmed { leg: st.role }, now);
                st.ctx.anchor(&st.agent, "ack", uas.request());
                st.feed.on_ack_rx.stamp(st.ctx);
                let loser = st.late_loser.as_ref().map(|late| late.1);
                if loser.is_some_and(|l| uas.request().to().tag() != Some(l)) {
                    super::answer::send_late_loser(st).await?;
                }
            }
        }
        // A BYE tears this leg down — UNLESS it names a dialog other than the
        // leg's confirmed one (C1/E3: the caller ACK+BYEs a losing fork's late
        // 200, §13.2.2.4): that BYE ends only the losing fork's dialog, the
        // winning dialog lives on, so it is 200'd (and its CSeq folded into the
        // dialog stream) but the leg is NOT terminated.
        "BYE" => {
            let is_fork_teardown = st
                .dialogs
                .confirmed
                .as_ref()
                .is_some_and(|d| uas.request().to().tag().is_some_and(|t| t != d.local_tag()));
            st.ctx.anchor(&st.agent, "bye", uas.request());
            let arrival = in_dialog_arrival(st.role, uas.request());
            if is_fork_teardown {
                uas.respond(200, "OK").try_send().await?;
                st.obs.record(arrival, now);
                return Ok(());
            }
            super::held_acks::flush_held_acks(st).await?;
            super::answers::answer_bye(st, uas).await?;
            st.obs.record(arrival, now);
            // An in-dialog ack this leg still awaits (a re-INVITE it answered, a
            // PRACK/UPDATE, …) is moot now the dialog ends (§15) — discharge it so
            // settle does not wait 32 s for an ack the torn-down peer can never send.
            super::answers::terminate(st).await?;
            super::held_pracks::fire(st, None).await?;
            discharge_on_teardown(st, now);
            st.obs.record(Observation::LegTerminated { leg: st.role }, now);
            st.scope.mark_terminated();
            super::clean_end::end_cleanly(st, Ending::Bye, now);
        }
        // A CANCEL (RFC 3261 §9.2): always 200 the CANCEL. If the INVITE is
        // still PENDING (a ring not yet answered, or a reliable 183 held for its
        // PRACK), 487 the retained INVITE txn (else the peer waits Timer C and
        // reaping hangs) and terminate the leg. But if we have ALREADY answered
        // — the 200 crossed the CANCEL (C2/E5) — the CANCEL "has no effect on the
        // call" (§9.2): 200 it and IGNORE it, leaving the confirmed dialog up so
        // the caller ACKs the 200 and BYEs. NEVER terminate an already-confirmed
        // leg on a late CANCEL.
        "CANCEL" => {
            uas.respond(200, "OK").try_send().await?;
            cancel_pending_initial(st, now, true).await?;
        }
        // In-dialog non-offer requests: 200 and fold the CSeq into the dialog's
        // gap detector (all methods share the dialog CSeq space, §12.2.1.1).
        // A NOTIFY ending her own subscription is a clean end too.
        "OPTIONS" if st.holds.answers.options == super::answers::OptionsReply::Never => {
            st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
        }
        "OPTIONS"
            if matches!(st.holds.answers.options, super::answers::OptionsReply::Refused(_)) =>
        {
            let super::answers::OptionsReply::Refused(status) = st.holds.answers.options else {
                return Ok(());
            };
            super::refusal::refusal(&mut uas, status, &[], None).try_send().await?;
            st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
        }
        "NOTIFY" if st.holds.answers.notify == super::answers::Reply::Never => {
            st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
            if super::clean_end::ends_own_subscription(st, uas.request()) {
                super::clean_end::end_cleanly(st, Ending::Notify, now);
            }
            st.holds.unanswered.push(uas);
        }
        "INFO" if st.holds.answers.info.is_some() => {
            let status = st.holds.answers.info.unwrap_or(500);
            super::refusal::refusal(&mut uas, status, &[], None).try_send().await?;
            st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
        }
        "NOTIFY" | "OPTIONS" | "INFO" | "MESSAGE" => {
            let mark = super::probe::mark_of_request(uas.request());
            let (status, reason) = st.agent.absorbing_answer(uas.request());
            let mut ok = uas.respond(status, reason);
            if let Some(mark) = mark {
                ok = ok.with_header(super::probe::PROBE_HEADER, &mark);
            }
            ok.try_send().await?;
            st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
            if method == "NOTIFY" && super::clean_end::ends_own_subscription(st, uas.request()) {
                super::clean_end::end_cleanly(st, Ending::Notify, now);
            }
        }
        // An in-dialog (re-)INVITE — an offer realign. Answer 200 WITH SDP; a
        // delayed-offer bodyless re-INVITE still gets 200 + our SDP (no
        // bodyless-200 fallthrough, RFC 3264 §5). The 200 opens an
        // answered-awaiting-ACK obligation (settle holds until the peer's ACK
        // lands — the endurance failure this harness exists to expose) and
        // advances this leg's realign sub-flow; the matching ACK confirms it.
        "INVITE" => {
            st.ctx.anchor(&st.agent, "reInvite", uas.request());
            // GLARE (C4/S5+S6, RFC 3261 §14.1 / RFC 3311 §5.2): if THIS leg has
            // its OWN offer outstanding when the peer's re-INVITE arrives — an
            // un-answered re-INVITE (S5) OR an un-answered UPDATE (S6) — reject
            // the peer's with `491 Request Pending` (never two overlapping
            // offer/answer rounds on one dialog). Hop-ACK obligation armed like
            // any non-2xx INVITE final; the peer closes it, backs off, and
            // retries. No realign sub-flow advances (the round did not complete).
            if offer_glares(st, &uas) {
                super::refusal::refusal(&mut uas, 491, &[], None).try_send().await?;
                arm_reject_final(st, &uas, 491);
                st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
                return Ok(());
            }
            if held_or_refused(st, uas).await? {
                return Ok(());
            }
        }
        // An UPDATE realign (RFC 3311) — answered 200 + SDP; its own 200
        // completes it (no ACK), so no obligation opens. COLLISION (C4/S6, RFC
        // 3311 §5.2): if THIS leg has its OWN offer outstanding (a re-INVITE or
        // UPDATE we sent, un-answered), the incoming UPDATE's offer glares —
        // reject it 491. Unlike the re-INVITE 491, an UPDATE's non-2xx final
        // takes NO hop-ACK (UPDATE is a non-INVITE transaction), so no
        // reject-final obligation is armed.
        "UPDATE" => {
            if offer_glares(st, &uas) {
                super::refusal::refusal(&mut uas, 491, &[], None).try_send().await?;
                st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
                return Ok(());
            }
            // C5 (RFC 3311 §5.1): the EARLY UPDATE's offer/answer completed —
            // release the held INVITE 200, but only once the reliable 183 was
            // also PRACKed (MUST-014); if the UPDATE raced ahead of the PRACK
            // the PRACK arm releases it instead.
            if st.hold_for_early_update {
                let sdp = st.uas_answer(&mut uas, None);
                respond_200_sdp(&mut uas, st.media.framing(), &sdp).await?;
                st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
                st.early_updated = true;
                maybe_answer_held_invite(st).await?;
            } else {
                held_or_refused(st, uas).await?;
            }
        }
        // Boxed: its state stays off the reactor future's own.
        "PRACK" => Box::pin(super::prack_rx::react_prack(st, uas)).await?,
        "REFER" => {
            refuse_transfer(&mut uas).await?;
            st.obs.record(in_dialog_arrival(st.role, uas.request()), now);
        }
        // Any other in-dialog method: a plain 200 (dialog-neutral).
        _ => {
            uas.respond(200, "OK").try_send().await?;
        }
    }
    Ok(())
}

/// Refuse a REFER no goal scripts: a 2xx would owe the NOTIFYs of the
/// subscription it forms (RFC 3515 §2.4.4).
async fn refuse_transfer(uas: &mut ServerTxn) -> Result<(), StepError> {
    super::refusal::refusal(uas, 405, &[], None).try_send().await
}

/// C5: release a [`Disposition::ReliableAnswerEarlyUpdate`] callee's HELD
/// INVITE 200, but only once BOTH the reliable 183 is PRACKed (RFC 3262
/// MUST-014) AND the early UPDATE is 200'd (RFC 3311 §5.1) — regardless of the
/// order those two arrive in. A no-op otherwise.
pub(super) async fn maybe_answer_held_invite(st: &mut ActorState<'_>) -> Result<(), StepError> {
    if st.hold_for_early_update && st.early_pracked && st.early_updated {
        if let Some(inv_txn) = st.pending_prack_answer.take() {
            answer_initial_invite(st, *inv_txn, None).await?;
        }
    }
    Ok(())
}

/// React to the inbound already queued while `pending` holds, so what landed
/// before a step (a final, a CANCEL) is handled before it.
pub(super) async fn react_queued(
    st: &mut ActorState<'_>,
    inbox: &mut Inbox,
    pending: fn(&ActorState<'_>) -> bool,
) -> Result<(), StepError> {
    while pending(st) {
        let Some(m) = inbox.try_take().await else { break };
        default_react(st, m).await?;
    }
    Ok(())
}

/// React to what landed with `step` where it decides the step, and say whether
/// the step still has its INVITE to act on: a final already delivered goes
/// before our CANCEL (RFC 3261 §9.1), and a CANCEL before the final to the
/// INVITE our callee holds, which draws 487 in its place (§9.2).
pub(super) async fn react_before(
    st: &mut ActorState<'_>,
    inbox: &mut Inbox,
    step: &GoalStep,
) -> Result<bool, StepError> {
    match step {
        GoalStep::Cancel { .. } => {
            react_queued(st, inbox, |st| st.dialogs.pending_invite.is_some()).await?;
            Ok(true)
        }
        GoalStep::Answer { .. } | GoalStep::Reject { .. } | GoalStep::Final(_) => {
            tokio::task::yield_now().await;
            react_queued(st, inbox, |st| st.held.is_some()).await?;
            Ok(st.held.is_some())
        }
        _ => Ok(true),
    }
}

/// Whether the offer `uas` brings glares with one of ours still awaiting its
/// answer on the dialog it rides (RFC 3261 §14.2, RFC 3311 §5.2).
fn offer_glares(st: &ActorState<'_>, uas: &ServerTxn) -> bool {
    let rode = DialogKey::of_message(uas.request().from().tag(), uas.request().to().tag());
    st.rounds.offer_open(&rode)
}

/// A renegotiation under this endpoint's [`Answers`](super::answers::Answers):
/// held, refused, or answered at once; one on an early dialog is answered at
/// once, and one arriving while another is held is refused 500 with
/// Retry-After (RFC 3261 §14.2, RFC 3311 §5.2). Returns whether it was held or
/// refused rather than answered.
async fn held_or_refused(st: &mut ActorState<'_>, uas: ServerTxn) -> Result<bool, StepError> {
    let confirmed = st.dialogs.confirmed.as_ref().is_some_and(|d| {
        uas.request().to().tag() == Some(d.local_tag())
            && uas.request().from().tag() == Some(d.remote_tag())
    });
    let answer = if confirmed {
        super::answers::answer_for(st, uas.request().method().as_str())
    } else {
        super::answers::Answer::default()
    };
    st.obs.record(in_dialog_arrival(st.role, uas.request()), Instant::now());
    if !st.holds.answered.is_empty() {
        super::answers::refuse(st, uas, 500).await?;
        return Ok(true);
    }
    if !answer.hold.is_zero() {
        super::answers::hold(st, uas, answer).await?;
        return Ok(true);
    }
    if let Some(status) = answer.refuse {
        super::answers::refuse_as_answered(st, uas, status).await?;
        return Ok(true);
    }
    answer_reoffer(st, uas).await?;
    Ok(false)
}

/// Answer the peer's re-INVITE or UPDATE `uas` with this endpoint's
/// description; a re-INVITE's 2xx then awaits its ACK and advances the leg's
/// realign sub-flow.
pub(super) async fn answer_reoffer(
    st: &mut ActorState<'_>,
    mut uas: ServerTxn,
) -> Result<(), StepError> {
    let now = Instant::now();
    let sdp = st.uas_answer(&mut uas, None);
    respond_200_sdp(&mut uas, st.media.framing(), &sdp).await?;
    if uas.request().method().as_str() != "INVITE" {
        return Ok(());
    }
    let cseq = uas.request().cseq().seq();
    let rode = DialogKey::of_message(uas.request().from().tag(), uas.request().to().tag());
    if uas.request().body().is_empty() {
        st.rounds.open(rode.clone(), Round::OfferIn2xx, cseq);
    }
    st.rounds.open(rode, Round::Answered, cseq);
    let local_tag = uas.request().to().tag().unwrap_or_default();
    st.obs.record(
        Observation::RequestSent {
            key: ObligationKey::on_dialog(st.role, ObligationKind::ReInvite, cseq, local_tag),
            detail: "realign 200 awaiting ACK".to_string(),
        },
        now,
    );
    st.obs.record(
        Observation::Subflow { leg: st.role, name: SUBFLOW_REALIGN, to: SubflowState::Answered },
        now,
    );
    Ok(())
}
