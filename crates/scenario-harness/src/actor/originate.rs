//! The origination recipes — every request this endpoint SENDS: the initial
//! INVITE (plain or template), in-dialog INFO/MESSAGE, delayed-offer
//! re-INVITE, UPDATE, OPTIONS keepalive pings, templated in-dialog/early
//! requests, and the §14.1 / RFC 3311 §5.2 glare-retry wait arms. What happens
//! to their RESPONSES lives in [`super::response`].

use std::time::Duration;

use tokio::time::Instant;

use sip_message::generators::InDialogMethod;
use sip_message::header::{retry_after_seconds, HeaderName};
use sip_message::{SipResponse, SipStr};
use sip_template::MessageTemplate;

use super::answer::discharge_on_teardown;
use super::framing::CarriesBody;
use super::ledger::{ObligationKey, ObligationKind};
use super::offer_rounds::Round;
use super::pacing::Dwell;
use super::runner::ActorState;
use super::session::DialogKey;
use super::state::Observation;
use crate::StepError;

/// Originate a plain in-dialog request (INFO/MESSAGE) carrying an optional
/// typed body + extra headers on the confirmed dialog, opening the method's
/// ledger obligation — its 2xx alone closes it (the reactor observes it).
pub(super) async fn originate_in_dialog(
    st: &mut ActorState<'_>,
    method: InDialogMethod,
    content_type: Option<String>,
    body: Option<Vec<u8>>,
    headers: Vec<(String, String)>,
) -> Result<(), StepError> {
    let now = Instant::now();
    let (key, dialog_clone) = {
        let dialog = st.dialogs.confirmed.as_mut().ok_or_else(|| StepError::UnexpectedKind {
            who: st.role.to_string(),
            detail: format!("{} goal with no confirmed dialog", method.as_str()),
        })?;
        let mut req = dialog.send_request(method);
        match (body, content_type) {
            // A typed body rides `with_body` (Content-Type + Content-Length);
            // an untyped body still ships under a generic type so
            // Content-Length is emitted.
            (Some(bytes), ct) => {
                req = req.with_body(ct.as_deref().unwrap_or("application/octet-stream"), bytes);
            }
            // A content-type with no body: emit it as a header (`with_body`
            // only stamps Content-Type for a non-empty body).
            (None, Some(ct)) => req = req.with_header("Content-Type", &ct),
            (None, None) => {}
        }
        for (name, value) in &headers {
            req = req.with_header(name, value);
        }
        // The 2xx arrives through the reactor (recv_any); the returned
        // transaction handle is not awaited on here.
        let (_txn, request) = req.try_send_with_request().await?;
        st.side.probe_sent(&request);
        // INFO/MESSAGE map to InDialog; any other method routed through this
        // goal opens under its own kind so its final still matches.
        let kind =
            ObligationKind::from_cseq_method(method.as_str()).unwrap_or(ObligationKind::InDialog);
        let tag = request.to().tag().unwrap_or_default();
        (ObligationKey::on_dialog(st.role, kind, request.cseq().seq(), tag), dialog.clone())
    };
    st.scope.set_confirmed(dialog_clone); // refresh so a teardown BYE stays valid
    st.obs.record(
        Observation::RequestSent { key, detail: format!("{} awaiting 2xx", method.as_str()) },
        now,
    );
    Ok(())
}

/// Originate the initial INVITE (plain or template-driven) and register the
/// caller bookkeeping — the shared realization of `Invite`/`InviteTemplate`.
pub(super) async fn originate_initial_invite(
    st: &mut ActorState<'_>,
    callee: &'static str,
    plan: Option<crate::realcall::InvitePlan>,
    template: Option<MessageTemplate>,
) -> Result<(), StepError> {
    let target = st
        .invite_targets
        .iter()
        .find(|(role, _)| *role == callee)
        .map(|(_, a)| a.clone())
        .ok_or_else(|| StepError::UnexpectedKind {
            who: st.role.to_string(),
            detail: format!("Invite goal has no bound target {callee:?}"),
        })?;
    let mut builder = st.agent.invite(&target);
    if let Some(offer) = st.media.offer_sdp() {
        let offer = st.sessions.invite(offer);
        builder = builder.framed(st.media.framing(), &offer);
    } else if let Some(body) = st.media.no_offer() {
        let (content_type, bytes, disposition) = body.body();
        builder = builder.with_body(&content_type, bytes);
        if let Some(d) = disposition {
            builder = builder.with_header("Content-Disposition", d);
        }
    }
    // The establishing INVITE consumes one ordinal in this actor's
    // originated-INVITE space; a declared delayed automatic covering it
    // (scoped here, or unscoped) holds its automatic ACK-to-2xx for the
    // declared duration (the reactor's `inv.ack()` honours it).
    let ordinal = st.originated_invites;
    st.originated_invites += 1;
    if let Some(delay) = st.ack_hold_for(ordinal) {
        builder = builder.delayed_ack(delay);
    }
    if let Some(tmpl) = &template {
        builder = builder.template(tmpl);
    }
    builder = match &plan {
        // The owned realization of `CallEnv::outgoing_invite` (route,
        // correlation stamp, egress rewrite) — the load/SUT path.
        Some(plan) => plan.apply(builder),
        // Plan-less: the toy-call path (optional bare proxy hop).
        None => match st.via {
            Some(via) => builder.through(via),
            None => builder,
        },
    };
    // A caller advertising `Supported: 100rel` (on the plan or a frozen
    // template header) awaits a reliable `183` — the `expected` of an
    // incidental shed/reject WrongStatus (linear `establish_100rel` parity).
    let advertises_100rel = plan.as_ref().is_some_and(|p| {
        p.headers.iter().any(|(n, v)| {
            n.eq_ignore_ascii_case("supported") && v.to_ascii_lowercase().contains("100rel")
        })
    }) || template.as_ref().is_some_and(|t| {
        t.headers().iter().any(|h| {
            sip_message::header::HeaderName::Supported.matches(&h.name)
                && h.value.to_ascii_lowercase().contains("100rel")
        })
    });
    if advertises_100rel {
        st.expected_provisional = 183;
    }
    let call = builder.try_send().await?;
    st.offers.invite_offered = call.offered();
    // Bind the new dialog to this actor at its shared endpoint, in the same poll
    // as the send — before the actor yields, so no response can precede it.
    if let Some(ep) = &st.endpoint {
        ep.own_dialog(call.call_id());
    }
    st.dialogs.pending_invite = Some(Box::new(call));
    // The caller APPEARS the moment she originates — so `all_terminated`
    // cannot fire (and the runner exit) before she has processed her own
    // INVITE's final. Without this, a callee that terminates immediately
    // (the `invite_reject` 486) can make the obs "all terminated" while
    // the caller's leg has not yet recorded a fact, so the runner exits
    // before she ACKs the reject (RFC 3261 §17.1.1.3). Monotone: a later
    // provisional/answer only advances the phase.
    st.obs.record(Observation::LegEarly { leg: st.role }, Instant::now());
    Ok(())
}

/// Send a templated request on the confirmed dialog (or, `early`, on the
/// still-pending INVITE's early dialog — RFC 3311 §5.1) and open the method's
/// ledger obligation, mirroring the semantic goal's bookkeeping (re-INVITE →
/// outstanding offer + retained txn for the 491 hop-ACK; UPDATE → outstanding
/// offer; BYE → teardown discharge first).
pub(super) async fn send_request_template(
    st: &mut ActorState<'_>,
    template: &MessageTemplate,
    early: bool,
) -> Result<(), StepError> {
    let now = Instant::now();
    let method =
        template.method().and_then(|m| InDialogMethod::try_from(m).ok()).ok_or_else(|| {
            StepError::UnexpectedKind {
                who: st.role.to_string(),
                detail: "RequestTemplate requires an in-dialog request template".to_string(),
            }
        })?;
    if method == InDialogMethod::Bye && !early {
        // A held ACK is sent BEFORE our own BYE (§15 — the renegotiation
        // completes before the dialog ends), then the hangup subsumes this
        // leg's pending in-dialog acks exactly like the semantic `Bye` goal.
        super::held_acks::flush_held_acks(st).await?;
        discharge_on_teardown(st, now);
    }
    let (txn, req, dialog_clone) = if early {
        let inv = st.dialogs.pending_invite.as_mut().ok_or_else(|| StepError::UnexpectedKind {
            who: st.role.to_string(),
            detail: "RequestTemplate{early} with no pending early dialog".to_string(),
        })?;
        let tag = inv.early_remote_tag().to_string();
        let mut b = inv.send_request(method).template(template);
        if !tag.is_empty() {
            b = b.with_to_tag(&tag);
        }
        let (txn, req) = b.try_send_with_request().await?;
        (txn, req, None)
    } else {
        let dialog = st.dialogs.confirmed.as_mut().ok_or_else(|| StepError::UnexpectedKind {
            who: st.role.to_string(),
            detail: "RequestTemplate with no confirmed dialog".to_string(),
        })?;
        let (txn, req) =
            dialog.send_request(method).template(template).try_send_with_request().await?;
        (txn, req, Some(dialog.clone()))
    };
    let cseq = req.cseq().seq();
    let kind =
        ObligationKind::from_cseq_method(method.as_str()).unwrap_or(ObligationKind::InDialog);
    let rode = DialogKey::of_message(req.from().tag(), req.to().tag());
    match method {
        InDialogMethod::Invite => {
            st.rounds.open(rode, Round::Reinvite, cseq);
            st.sent_reinvite_txns.insert(cseq, Box::new(txn));
            // Consumes an ordinal in the actor's originated-INVITE space — a
            // scoped delayed automatic resolves against it at the 2xx.
            st.reinvite_ordinals.insert(cseq, st.originated_invites);
            st.originated_invites += 1;
        }
        InDialogMethod::Update => {
            st.rounds.open(rode, Round::Update, cseq);
        }
        _ => {}
    }
    if let Some(d) = dialog_clone {
        st.scope.set_confirmed(d); // refresh so a teardown BYE stays valid
    }
    st.obs.record(
        Observation::RequestSent {
            key: ObligationKey::on_dialog(st.role, kind, cseq, req.to().tag().unwrap_or_default()),
            detail: format!("templated {} awaiting final", method.as_str()),
        },
        now,
    );
    Ok(())
}

/// Originate `method` on the caller's EARLY dialog — the still-pending
/// INVITE's, addressed by the To-tag its provisional taught, so the request
/// rides that early dialog's own CSeq sequence (RFC 3261 §12.2.1.1). An
/// UPDATE carries this leg's offer and marks it outstanding (RFC 3311 §5.1);
/// another method carries `typed`, a media type and its body.
/// Opens the method's obligation, closed by its final.
pub(super) async fn originate_early(
    st: &mut ActorState<'_>,
    method: InDialogMethod,
    typed: Option<(&str, &[u8])>,
) -> Result<(), StepError> {
    let now = Instant::now();
    let framing = st.media.framing();
    let no_early = || StepError::UnexpectedKind {
        who: st.role.to_string(),
        detail: format!("early {} with no pending early dialog", method.as_str()),
    };
    let inv = st.dialogs.pending_invite.as_ref().ok_or_else(no_early)?;
    let (tag, dialog) = (
        inv.early_remote_tag().to_string(),
        DialogKey::of(inv.local_tag(), inv.early_remote_tag()),
    );
    let offer = (method == InDialogMethod::Update).then(|| st.reoffer(dialog, crate::OFFER_SDP));
    let inv = st.dialogs.pending_invite.as_mut().ok_or_else(no_early)?;
    let mut req = inv.send_request(method);
    if let Some(offer) = &offer {
        req = req.framed(framing, offer);
    }
    if let Some((content_type, body)) = typed {
        req = req.with_body(content_type, body.to_vec());
    }
    if !tag.is_empty() {
        req = req.with_to_tag(&tag);
    }
    let (_txn, req) = req.try_send_with_request().await?;
    let cseq = req.cseq().seq();
    let kind =
        ObligationKind::from_cseq_method(method.as_str()).unwrap_or(ObligationKind::InDialog);
    if method == InDialogMethod::Update {
        st.rounds.open(
            DialogKey::of_message(req.from().tag(), req.to().tag()),
            Round::Update,
            cseq,
        );
    }
    st.obs.record(
        Observation::RequestSent {
            key: ObligationKey::on_dialog(st.role, kind, cseq, req.to().tag().unwrap_or_default()),
            detail: format!("early {} awaiting 2xx", method.as_str()),
        },
        now,
    );
    Ok(())
}

/// Originate ONE re-INVITE on the confirmed dialog, carrying this endpoint's
/// offer where `offers`, else bodyless (a delayed offer), and register its
/// bookkeeping: open the `ReInvite` obligation keyed on its CSeq,
/// open its [`Round::Reinvite`] (the 2xx-ACK / completion path) and retain
/// the client transaction in `sent_reinvite_txns` so a NON-2xx final (a 491
/// glare reject, C4/S5) can be hop-ACKed. Shared by [`GoalStep::Reinvite`] and
/// the §14.1 glare RETRY arm — so a retried re-INVITE is byte-identical to the
/// first (fresh CSeq, same delayed-offer shape).
pub(super) async fn originate_reinvite(
    st: &mut ActorState<'_>,
    offers: bool,
) -> Result<(), StepError> {
    let now = Instant::now();
    let framing = st.media.framing();
    let no_dialog = || StepError::UnexpectedKind {
        who: st.role.to_string(),
        detail: "Reinvite with no confirmed dialog".to_string(),
    };
    let confirmed = st.dialogs.confirmed.as_ref().ok_or_else(no_dialog)?;
    let session = DialogKey::of(confirmed.local_tag(), confirmed.remote_tag());
    let offer = offers.then(|| st.reoffer(session.clone(), crate::OFFER_SDP));
    let (key, dialog_clone, txn) = {
        let dialog = st.dialogs.confirmed.as_mut().ok_or_else(no_dialog)?;
        let mut req = dialog.send_request(InDialogMethod::Invite);
        if let Some(offer) = &offer {
            req = req.framed(framing, offer);
        }
        let txn = req.try_send().await?;
        let cseq = dialog.local_cseq();
        let key =
            ObligationKey::on_dialog(st.role, ObligationKind::ReInvite, cseq, dialog.remote_tag());
        (key, dialog.clone(), txn)
    };
    st.rounds.open(session, Round::Reinvite, key.cseq);
    st.sent_reinvite_txns.insert(key.cseq, Box::new(txn));
    // This origination consumes an ordinal in the actor's originated-INVITE
    // space — a scoped delayed automatic resolves against it at the 2xx.
    st.reinvite_ordinals.insert(key.cseq, st.originated_invites);
    st.originated_invites += 1;
    st.scope.set_confirmed(dialog_clone); // refresh so a teardown BYE stays valid
    st.obs.record(
        Observation::RequestSent { key, detail: "re-INVITE awaiting 2xx".to_string() },
        now,
    );
    Ok(())
}

/// Originate ONE in-dialog UPDATE (RFC 3311) carrying this leg's offer, opening
/// the `Update` obligation and its [`Round::Update`]. Shared by
/// [`GoalStep::Update`] and the S6 collision RETRY arm.
pub(super) async fn originate_update(st: &mut ActorState<'_>) -> Result<(), StepError> {
    let now = Instant::now();
    let no_dialog = || StepError::UnexpectedKind {
        who: st.role.to_string(),
        detail: "Update with no confirmed dialog".to_string(),
    };
    let confirmed = st.dialogs.confirmed.as_ref().ok_or_else(no_dialog)?;
    let session = DialogKey::of(confirmed.local_tag(), confirmed.remote_tag());
    let offer = st.reoffer(session.clone(), crate::OFFER_SDP);
    let (key, dialog_clone) = {
        let dialog = st.dialogs.confirmed.as_mut().ok_or_else(no_dialog)?;
        let framing = st.media.framing();
        let _upd =
            dialog.send_request(InDialogMethod::Update).framed(framing, &offer).try_send().await?;
        let cseq = dialog.local_cseq();
        let key =
            ObligationKey::on_dialog(st.role, ObligationKind::Update, cseq, dialog.remote_tag());
        (key, dialog.clone())
    };
    st.rounds.open(session, Round::Update, key.cseq);
    st.scope.set_confirmed(dialog_clone); // refresh so a teardown BYE stays valid
    st.obs.record(Observation::RequestSent { key, detail: "update awaiting 200".to_string() }, now);
    Ok(())
}

/// Re-send an UPDATE refused `491` on the dialog `rode` it rode: the confirmed
/// one, a held callee's early dialog, or the caller's (RFC 3311 §5.2). Nothing
/// where that dialog is no longer the leg's: another fork answered, or rings
/// since, or the INVITE failed (RFC 3261 §12.3, §13.2.2.4).
pub(super) async fn retry_update(
    st: &mut ActorState<'_>,
    rode: DialogKey,
) -> Result<(), StepError> {
    if st.held.is_some() && st.dialogs.confirmed.is_none() {
        let fork = st.early_update_fork;
        return super::held::callee_early_request(st, InDialogMethod::Update, fork).await;
    }
    let confirmed =
        st.dialogs.confirmed.as_ref().map(|d| DialogKey::of(d.local_tag(), d.remote_tag()));
    let early = || {
        let invite = st.dialogs.pending_invite.as_ref()?;
        Some(DialogKey::of(invite.local_tag(), invite.early_remote_tag()))
    };
    match confirmed {
        Some(dialog) if dialog == rode => originate_update(st).await,
        None if early() == Some(rode) => originate_early(st, InDialogMethod::Update, None).await,
        _ => Ok(()),
    }
}

/// Send ONE in-dialog OPTIONS keepalive ping on the confirmed dialog and read
/// its 200 inline — the reactor is parked on the goal arm during the ping, so
/// the 200 is consumed here (mirrors the linear `options_hold`/`long_call`
/// pings). The FIRST ping stamps the `keepalive_ack` feed exactly once.
pub(super) async fn ping_options_once(st: &mut ActorState<'_>) -> Result<(), StepError> {
    let (mut opt, dialog_clone) = {
        let dialog = st.dialogs.confirmed.as_mut().ok_or_else(|| StepError::UnexpectedKind {
            who: st.role.to_string(),
            detail: "Options goal with no confirmed dialog".to_string(),
        })?;
        let opt = dialog.try_request(InDialogMethod::Options, None).await?;
        (opt, dialog.clone())
    };
    st.scope.set_confirmed(dialog_clone); // refresh so a teardown BYE stays valid
    opt.try_expect(200).await?;
    if !st.saw_options_200 {
        st.saw_options_200 = true;
        st.feed.on_options_ok.stamp(st.ctx);
    }
    Ok(())
}

/// The retries one renegotiation gets before its refusal stands: a far end
/// that refuses every attempt leaves the session as it was (RFC 3261 §14.1).
const MAX_REINVITE_RETRIES: u32 = 3;

/// Schedule the retry a non-2xx final to our re-INVITE asks for (RFC 3261
/// §14.1): a 500 stating Retry-After after that delay (the peer's own INVITE
/// had no final yet, §14.2); a 491 after the owner/non-owner dwell — the
/// owner of the Call-ID (the originating actor) waits a random T in [2.1, 4]
/// s, a non-owner one in [0, 2] s, fixed in range so the paused-clock test is
/// deterministic. A replay plan suppresses the retry: the script carries the
/// captured one ([`Automatics::suppress_491_retry`](super::Automatics)), and
/// a renegotiation refused past [`MAX_REINVITE_RETRIES`] is not retried.
/// Returns whether a retry was scheduled.
pub(super) fn schedule_reinvite_retry(st: &mut ActorState<'_>, resp: &SipResponse) -> bool {
    if st.automatics.suppress_491_retry || st.reinvite_retries >= MAX_REINVITE_RETRIES {
        st.reinvite_retries = 0;
        return false;
    }
    let asked_later = (resp.status() == 500)
        .then(|| retry_after_seconds(resp.raw(HeaderName::RetryAfter).map(SipStr::owned)))
        .flatten();
    let delay = match (asked_later, resp.status()) {
        (Some(secs), _) => Duration::from_secs(secs.into()),
        (None, 491) if st.originates => Duration::from_millis(2500),
        (None, 491) => Duration::from_millis(1000),
        _ => {
            st.reinvite_retries = 0;
            return false;
        }
    };
    st.reinvite_retries += 1;
    st.reinvite_retry_offers = st
        .sent_reinvite_txns
        .get(&resp.cseq().seq())
        .and_then(|txn| txn.sent_invite())
        .is_some_and(|req| req.sdp().is_some());
    st.reinvite_retry = Some(st.dwell(Dwell::Retry, delay));
    true
}
