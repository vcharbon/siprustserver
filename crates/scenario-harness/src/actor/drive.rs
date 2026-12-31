//! The goal-step dispatcher — turns one due [`GoalStep`] into wire activity
//! and ledger bookkeeping. Origination recipes live in [`super::originate`];
//! scripted reception/respond realizations live in [`super::script`].

use tokio::time::Instant;

use sip_message::generators::InDialogMethod;

use super::answer::discharge_on_teardown;
use super::goals::{FinalAssert, GoalStep};
use super::held::{answer_held, callee_early_request, reject_held, ring};
use super::ledger::{ObligationKey, ObligationKind};
use super::originate::{
    originate_early, originate_in_dialog, originate_initial_invite, originate_reinvite,
    originate_update, ping_options_once, send_request_template,
};
use super::pacing::Dwell;
use super::runner::ActorState;
use super::script::{consume_final_fact, drive_respond, expect_request, expect_response};
use super::session::Reoffer;
use super::state::{LegPhase, Observation};
use crate::StepError;

/// The peer's BYE ended this party's confirmed dialog first (RFC 3261
/// §15.1.2): its own hang-up has nothing left to end.
fn peer_ended_dialog(st: &ActorState<'_>) -> bool {
    st.dialogs.confirmed.is_some()
        && st.obs.with_snapshot(|s| s.leg(st.role).phase() == LegPhase::Terminated)
}

/// Drive one scripted goal step.
pub(super) async fn drive_goal(st: &mut ActorState<'_>, step: GoalStep) -> Result<(), StepError> {
    match step {
        GoalStep::Invite { callee, plan } => {
            originate_initial_invite(st, callee, plan, None).await?;
        }
        // The template twin of `Invite`: frozen headers/body ride verbatim,
        // routing and bookkeeping identical.
        GoalStep::InviteTemplate { callee, plan, template } => {
            if template.method().map(|m| m.as_str()) != Some("INVITE") {
                return Err(StepError::UnexpectedKind {
                    who: st.role.to_string(),
                    detail: "InviteTemplate requires an INVITE request template".to_string(),
                });
            }
            originate_initial_invite(st, callee, plan, Some(template)).await?;
        }
        // An in-dialog (or early-dialog) request from a template; method read
        // from the template. Opens the method's ledger obligation.
        GoalStep::RequestTemplate { template, early } => {
            send_request_template(st, &template, early).await?;
        }
        // Answer the bound server transaction from the template (status/reason
        // read from it) — provisional-non-consuming, final-consuming.
        GoalStep::RespondTemplate { template, early } => {
            let Some((status, _)) = template.status() else {
                return Err(StepError::UnexpectedKind {
                    who: st.role.to_string(),
                    detail: "RespondTemplate requires a response template".to_string(),
                });
            };
            drive_respond(st, status, Some(&template), early, "RespondTemplate").await?;
        }
        // Answer the bound server transaction by POLICY — the completion verb.
        GoalStep::Respond { status } => {
            drive_respond(st, status, None, None, "Respond").await?;
        }
        GoalStep::ExpectResponse { status, cseq_method, body, early, ack_body: _, matcher } => {
            expect_response(st, status, cseq_method.as_deref(), body, early, matcher.as_ref())?;
        }
        GoalStep::ExpectRequest { kind, body, matcher, rank } => {
            expect_request(st, &kind, body, rank, matcher.as_ref())?;
        }
        GoalStep::ObserveFinal { key, expected, cseq_method } => {
            let fact = consume_final_fact(st, cseq_method.as_deref())?;
            st.obs.record(
                Observation::ReplayFinal { key, expected, observed: fact.status },
                Instant::now(),
            );
        }
        GoalStep::ExpectFinal { assert, cseq_method } => {
            let fact = consume_final_fact(st, cseq_method.as_deref())?;
            let (ok, want) = match assert {
                FinalAssert::Exact(s) => (fact.status == s, s),
                FinalAssert::Class(c) => (fact.status / 100 == c, c * 100),
                FinalAssert::NonError => (fact.status < 400, 200),
            };
            if !ok {
                return Err(StepError::WrongStatus {
                    who: st.role.to_string(),
                    expected: want,
                    got: fact.status,
                    reason: fact.reason,
                });
            }
        }
        GoalStep::Refer { refer_to, authorization, referred_by } => {
            let now = Instant::now();
            let (key, dialog_clone, request) = {
                let dialog =
                    st.dialogs.confirmed.as_mut().ok_or_else(|| StepError::UnexpectedKind {
                        who: st.role.to_string(),
                        detail: "Refer goal with no confirmed dialog".to_string(),
                    })?;
                let mut refer =
                    dialog.send_request(InDialogMethod::Refer).with_header("Refer-To", &refer_to);
                if let Some(api) = &authorization {
                    refer = refer.with_header("X-Api-Call", api);
                }
                if let Some(referrer) = &referred_by {
                    refer = refer.with_header("Referred-By", referrer);
                }
                // The 202 arrives through the reactor (recv_any) — the returned
                // transaction handle is not awaited on.
                let (_txn, request) = refer.try_send_with_request().await?;
                let key = ObligationKey::on_dialog(
                    st.role,
                    ObligationKind::Refer,
                    request.cseq().seq(),
                    request.to().tag().unwrap_or_default(),
                );
                (key, dialog.clone(), request)
            };
            // The REFER's only receiver is the SUT itself (it builds the C leg),
            // so it is anchored as a SENT message on this leg's lane.
            st.ctx.anchor_sent(&st.agent, "refer", &request);
            st.scope.set_confirmed(dialog_clone); // refresh so a teardown BYE stays valid
            st.obs.record(
                Observation::RequestSent { key, detail: "refer awaiting 202".to_string() },
                now,
            );
        }
        // A delayed-offer (bodyless) re-INVITE: send it, open the ReInvite
        // obligation keyed on its CSeq; the reactor ACKs the 2xx with the answer
        // SDP and stamps `on_reinvite_ok` (see `react_response`).
        GoalStep::Reinvite => {
            originate_reinvite(st, false).await?;
        }
        GoalStep::Reoffer { change, by } => {
            st.sessions.change(change);
            reoffer(st, by).await?;
        }
        GoalStep::RefuseReinvites(status) => {
            let answers = &mut st.holds.answers;
            answers.reinvite.refuse = Some(status);
            answers.refusals = None;
        }
        // An in-dialog UPDATE (RFC 3311) carrying this leg's offer: send it, open
        // the Update obligation; its 200 closes it (no ACK) and stamps
        // `on_update_ok` (see `react_response`).
        GoalStep::Update => {
            originate_update(st).await?;
        }
        // C5 (RFC 3311 §5.1): an EARLY UPDATE on the still-pending INVITE's
        // EARLY dialog (its reliable provisional already PRACKed); its 200
        // releases the callee's held INVITE 200.
        GoalStep::UpdateEarly => {
            originate_early(st, InDialogMethod::Update, None).await?;
        }
        GoalStep::EarlyInfo { content_type, body } => {
            originate_early(st, InDialogMethod::Info, Some((content_type, body))).await?;
        }
        // A request on an early dialog: the caller's pending INVITE's, or a
        // held callee's own.
        GoalStep::EarlyRequest { method, fork } => {
            if st.dialogs.pending_invite.is_some() {
                originate_early(st, method, None).await?;
            } else {
                callee_early_request(st, method, fork).await?;
            }
        }
        GoalStep::Ring { forks, reliable } => ring(st, forks, reliable).await?,
        GoalStep::Answer { winner, loser_late_200 } => {
            answer_held(st, winner, loser_late_200).await?
        }
        GoalStep::Reject { status, retry_after } => reject_held(st, status, retry_after).await?,
        GoalStep::Provisional(p) => super::provisional::send_provisional(st, p).await?,
        GoalStep::Final(f) => super::provisional::send_final(st, f).await?,
        // One in-dialog OPTIONS keepalive ping; its 200 arrives through the
        // reactor, which stays free to answer whatever crosses it.
        GoalStep::Options => {
            originate_in_dialog(st, InDialogMethod::Options, None, None, Vec::new()).await?;
        }
        // The OPTIONS-keepalive hold loop: ping every `cadence` until `hold`
        // elapses. Each 200 is read inline; the first stamps `keepalive_ack`.
        GoalStep::EveryOptions { cadence, hold } => {
            let start = Instant::now();
            while start.elapsed() < hold {
                let next = st.dwell(Dwell::Keepalive, cadence);
                tokio::select! {
                    () = tokio::time::sleep_until(next) => {}
                    () = st.ctx.stop().stopped() => break,
                }
                ping_options_once(st).await?;
            }
        }
        // CANCEL the still-pending initial INVITE (RFC 3261 §9.1). KEEP the
        // pending INVITE so its `487` still routes to it (→ `Failed{487}` →
        // LegTerminated); the peer's CANCEL→200+487 is handled reactively. The
        // CANCEL's own transaction is an obligation its final closes, so the
        // call settles only once the server answered it.
        GoalStep::Cancel { stated } => {
            if let Some(inv) = st.dialogs.pending_invite.as_ref() {
                let stated: Vec<(&str, &str)> =
                    stated.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                let cseq = inv.invite_cseq();
                let _cxl = inv.try_cancel_stating(&stated).await?;
                let now = Instant::now();
                st.obs.record(Observation::CancelSent { leg: st.role }, now);
                st.obs.record(
                    Observation::RequestSent {
                        key: ObligationKey::new(st.role, ObligationKind::Cancel, cseq),
                        detail: "CANCEL awaiting its final".to_string(),
                    },
                    now,
                );
            }
        }
        // A plain in-dialog request (INFO/MESSAGE) carrying an optional typed
        // body + extra headers: send it on the confirmed dialog and open the
        // InDialog obligation keyed on its CSeq. Its 2xx closes it (no ACK, no
        // sub-flow — the `_` arm of `react_response`'s obligation match); a
        // dropped request or its 2xx holds the settle barrier until re-emitted,
        // exactly like a lost NOTIFY.
        GoalStep::InDialog { method, content_type, body, headers } => {
            originate_in_dialog(st, method, content_type, body, headers).await?;
        }
        GoalStep::InDialogFrom { method, content_type, body, headers } => {
            let body = st.obs.with_snapshot(|s| (body.0)(s));
            originate_in_dialog(st, method, content_type, Some(body), headers).await?;
        }
        GoalStep::Stray(stray) => super::side_acts::send_stray(st, stray).await?,
        GoalStep::Bye => {
            if !peer_ended_dialog(st) {
                hang_up(st, &[], "Bye").await?;
            }
        }
        GoalStep::ByeIfConfirmed => {
            if st.dialogs.confirmed.is_some() {
                hang_up(st, &[], "ByeIfConfirmed").await?;
            }
        }
        GoalStep::ByeWith { headers } => hang_up(st, &headers, "ByeWith").await?,
    }
    Ok(())
}

/// Hang up the confirmed dialog with a BYE carrying `headers`, the goal
/// `goal` failing when there is none. Every probe must have its answer; a
/// held ACK, a held final and a held PRACK go first, and the in-dialog
/// acknowledgements still awaited are discharged before the BYE's own
/// obligation opens: the terminating dialog subsumes them (RFC 3261 §15).
///
/// `Bye` alone yields to a peer whose BYE ended the dialog first
/// ([`peer_ended_dialog`]), `ByeIfConfirmed` to a leg that never confirmed
/// one; `ByeWith` states a deviation its test needs sent, so it never yields.
pub(super) async fn hang_up(
    st: &mut ActorState<'_>,
    headers: &[(String, String)],
    goal: &str,
) -> Result<(), StepError> {
    let now = Instant::now();
    st.side.no_probe_unanswered(st.role)?;
    super::held_acks::flush_held_acks(st).await?;
    super::answers::fire(st, None).await?;
    super::held_pracks::fire(st, None).await?;
    discharge_on_teardown(st, now);
    let dialog = st.dialogs.confirmed.as_mut().ok_or_else(|| StepError::UnexpectedKind {
        who: st.role.to_string(),
        detail: format!("{goal} goal with no confirmed dialog"),
    })?;
    let mut req = dialog.send_request(InDialogMethod::Bye);
    for (name, value) in headers {
        req = req.with_header(name, value);
    }
    req.try_send().await?;
    let key = ObligationKey::on_dialog(
        st.role,
        ObligationKind::Bye,
        dialog.local_cseq(),
        dialog.remote_tag(),
    );
    let dialog = dialog.clone();
    st.scope.set_confirmed(dialog);
    st.obs.record(Observation::RequestSent { key, detail: "hangup".to_string() }, now);
    Ok(())
}

/// Re-offer the session on the confirmed dialog by `by`.
async fn reoffer(st: &mut ActorState<'_>, by: Reoffer) -> Result<(), StepError> {
    match by {
        Reoffer::Reinvite => originate_reinvite(st, true).await,
        Reoffer::Update => originate_update(st).await,
    }
}
