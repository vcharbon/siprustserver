//! The pre-dispatch pipeline: every event enters here once. Data-path metrics,
//! per-peer timeout attribution, the out-of-dialog OPTIONS health responder,
//! resolution (a copy of the INVITE of a call awaiting its restore included,
//! [`super::unrestored`]; an event resolving to no call goes
//! to [`super::unroutable`]; another primary's copy of an initial INVITE is
//! dropped, held or answered the bare 503, [`super::foreign_copy`]; a request
//! or an unmatched response on another home than its dialog's leg is refused,
//! its call untouched, [`super::wrong_home`]), a
//! new INVITE's router rungs of the admission ladder ([`super::admit`]), then
//! the offer of the event's [`Turn`] to its call's queue under its dispatch
//! class ([`crate::dispatch::class`]). The router acts on the offer: an
//! admitted new INVITE spends its CPS token once its turn is queued, the reaper
//! hears a call past its lifetime cap or at its overflow ceiling, and a
//! discarded request is paid what it is owed ([`super::owed`]). A new INVITE's
//! turn, a copy's included, carries the setup budget and the start bound from
//! its own receipt, a re-ask's a fresh budget and the start bound from the
//! receipt its record states ([`SetupBudget`]).

use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use futures_util::FutureExt;
use sip_message::{SipMessage, SipRequest};
use tokio::time::Instant;

use super::admit;
use super::deferred_parks::DeferredParks;
use super::owed::OwedAnswer;
use super::peer_metrics::classify_b2bua_peer;
use super::resolve::{
    attributed_on_resolution, initial_invite_copy, marks_another_call, replica_takeover, resolve,
    InitialInvite,
};
use super::responses::{build_420, build_options_health_response};
use super::sender::{name_kept, Sender};
use super::turn::Turn;
use super::txn_event::Arrival;
use super::unroutable::Lookup;
use super::RouterCtx;
use crate::dispatch::{Discard, Discarded, DispatchClass, Outcome};
use crate::setup_budget::SetupBudget;
use crate::turn_probe::SharedStep;
use b2bua_sdk::event::CallEvent;

/// Queue `event`, a notice the router raises itself for the call it names or
/// one it raised already, on that call's queue, never awaiting; whether it was
/// queued. A queue is
/// released under its call's lock only by the turn that ended the call or
/// let a copy of it go, so a notice discarded behind that release owes
/// nothing.
pub(super) fn queue_notice(ctx: &Arc<RouterCtx>, event: CallEvent) -> bool {
    let res = resolve(ctx, &event, None);
    let Some(call_ref) = res.call_ref.clone() else { return false };
    let class = DispatchClass::of(&event, false).unwrap_or(DispatchClass::Internal);
    let (matched_client_txn, unborn, budget) = (false, None, SetupBudget::NONE);
    let turn = Turn {
        ctx: ctx.clone(),
        event,
        matched_client_txn,
        #[cfg(feature = "media")]
        keys: None,
        res,
        class,
        unborn,
        budget,
    };
    matches!(ctx.dispatcher.offer(&call_ref, turn, class).outcome, Outcome::Queued)
}

/// Take in `event`, one the router raises itself for the call it names,
/// behind a panic boundary of its own ([`super::intake`]).
pub(super) async fn on_event(
    ctx: &Arc<RouterCtx>,
    event: CallEvent,
    arrival: Arrival,
    parks: Option<&DeferredParks>,
) {
    let mut event = Some(event);
    let taking = AssertUnwindSafe(judge(ctx, &mut event, &arrival, parks)).catch_unwind().await;
    super::intake::ended(ctx, taking, event, &arrival, parks).await;
}

/// Whether `event` is an out-of-dialog OPTIONS, the front proxy's keepalive.
pub(super) fn is_keepalive(event: &CallEvent) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Request(req) = message.as_ref() else { return false };
    req.method() == "OPTIONS" && req.to().tag().is_none()
}

/// Take the event `held` in, with what the transaction layer states of it, amid the
/// parks a bulk reclaim deferred, `parks`: a copy of one of those calls'
/// INVITE is that call's ([`DeferredParks`]). An event the router raises
/// itself names its call and passes none. A request found by dialog
/// identity, through the acting-backup backstop included, has its server
/// transaction attributed to its call by [`attach_arrival`]. The event leaves
/// `held` with its turn alone, and is back there once its queue discarded that
/// turn: a panic that unwinds from here leaves it to whoever settles it.
pub(super) async fn judge(
    ctx: &Arc<RouterCtx>,
    held: &mut Option<CallEvent>,
    arrival: &Arrival,
    parks: Option<&DeferredParks>,
) {
    let Some(event) = held.as_ref() else { return };
    let Arrival { matched_client_txn, opened_at, ref silent, .. } = *arrival;
    if super::late_trying::is_moot(ctx, event).await {
        return;
    }
    ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Event(event));
    meter(ctx, event);

    // Per-peer timeout attribution (observability only;
    // b2bua_peer_failures_total{peer,scope,kind}). A client transaction gave up
    // with no final response: split response_timeout (Timer B/F) vs
    // transaction_timeout (the long out-of-dialog INVITE backstop) by the
    // forwarded `timeout_kind`, and classify the peer internal/external against
    // the configured outbound proxy. `destination == None` (legacy txns) is
    // skipped rather than fabricated.
    if let CallEvent::Timeout { destination: Some(dest), timeout_kind, .. } = event {
        let kind = match timeout_kind {
            call::TxnTimeoutKind::Response => {
                crate::peer_failures::PeerFailureKind::ResponseTimeout
            }
            call::TxnTimeoutKind::Transaction => {
                crate::peer_failures::PeerFailureKind::TransactionTimeout
            }
            call::TxnTimeoutKind::Unreachable => crate::peer_failures::PeerFailureKind::SendFailure,
        };
        match silent {
            Some(peer) => ctx.metrics.record_failure_of(peer, kind),
            None => ctx.metrics.record_peer_failure(
                dest,
                classify_b2bua_peer(ctx.outbound_proxy.as_deref(), dest),
                kind,
            ),
        }
    }

    // A self-release notice for a call this node holds no takeover copy of
    // has nothing to shed.
    if let Some(call_ref) = super::quiesced::notice_of(event) {
        if !ctx.state.is_takeover(call_ref) {
            return;
        }
    }

    // Out-of-dialog OPTIONS keepalive: self-report readiness (ADR-0011 X6) on
    // its two axes (ADR-0050 §2), read by the front proxy's health probe, and
    // take the proxy's dead verdicts it carries (ADR-0050 §3).
    if let CallEvent::Sip { message, src, home, .. } = event {
        if let SipMessage::Request(req) = message.as_ref() {
            if is_keepalive(event) {
                answer_keepalive(ctx, req, (*src, *home)).await;
                return;
            }
        }
    }

    let mut res = resolve(ctx, event, arrival.sent_for());
    if arrival.sent_for().is_some_and(|sent_for| marks_another_call(event, sent_for)) {
        ctx.metrics.bump_response_marks_rewritten();
    }
    let mut lookup = Lookup::Answered;
    match initial_invite_copy(ctx, event, &res, parks).await {
        InitialInvite::Own => {}
        InitialInvite::CopyOf { hit, unanswered } => {
            if unanswered {
                relinquish_arrival(ctx, event).await;
            }
            res.copy_of(hit, event);
        }
        InitialInvite::Unrestored => res.unrestored_copy = true,
        InitialInvite::Foreign { primary } => {
            let reentered = || super::dead_verdict::reentered_receipt(ctx, event);
            let received = opened_at.or_else(reentered).unwrap_or_else(Instant::now);
            super::foreign_copy::take(ctx, event, &primary, received).await;
            return;
        }
    }
    if res.call_ref.is_none() {
        // Acting-backup takeover BACKSTOP. The normal in-dialog key is the R-URI
        // `callref` param the B2BUA Contact stamps and the proxy preserves under
        // loose routing — so `resolve` (above) already keys the dialog from it,
        // and sip-txn `extract_ruri_call_ref` attributes the server txn by the
        // SAME key (the self-release count gate, ADR-0014). This branch only fires
        // when that param is absent AND our in-memory `sip_index` is empty — a
        // pure backup that never primary-served the call. Re-key the dialog from
        // the replica store's SIP index (the puller imported it) before declaring
        // the event unroutable, so a failed-over in-dialog request is not silently
        // dropped and the dialog can still terminate on the backup.
        match replica_takeover(ctx, event).await {
            Ok(Some(hit)) => res.found_by_index(hit, event),
            Ok(None) => {}
            Err(_) => lookup = Lookup::Failed,
        }
    }
    let call_ref = match res.call_ref.clone() {
        Some(r) => r,
        None => {
            let unrestored = lookup == Lookup::Answered
                && super::unrestored::left_naming_no_call_ref(ctx, event).await;
            if !unrestored {
                super::unroutable::on_unroutable(ctx, event, lookup).await;
            }
            return;
        }
    };
    if super::wrong_home::refused(ctx, (event, matched_client_txn), &res, &call_ref).await {
        return;
    }
    attach_arrival(ctx, event, &call_ref).await;

    // ── Setup-CANCEL mark ──────────────────────────────────────────────
    // An out-of-dialog CANCEL means the txn layer just finalized the initial
    // INVITE (200 + 487 sent, or held for the turn that writes the CANCEL).
    // The `Cancelled` event queues on the per-call FIFO BEHIND the
    // initial-INVITE turn (waiting for a permit, or parked on its decision
    // round trip), so the call model cannot learn
    // the caller is gone until that turn ends — mark it here (the run loop) so
    // the turn (`process::initial_invite_turn`) skips the decision of a setup
    // not yet ruled, writes the CANCEL of one whose decision runs, and drops a
    // route/reject landing on the cancelled call.
    // The mark names the cancelled INVITE's CSeq: only that INVITE's turn
    // reads it. An in-dialog CANCEL targets one re-INVITE transaction, never
    // the call setup, and is not marked. Gated on that INVITE being here —
    // admitted and waiting for its turn, the live call's own during its
    // decision round trip, or that of a call whose bulk park was deferred,
    // whose arming settles it — so the setup window always marks, while the CANCEL
    // of an INVITE refused or discarded, or one reaching a queue whose call
    // was released, marks nothing no release would clear.
    if let CallEvent::Cancelled { in_dialog: false, invite_cseq: Some(cseq), .. } = event {
        let deferred = parks.is_some_and(|parks| parks.invite_here(&call_ref, *cseq));
        if deferred || admit::cancelled_here(ctx, &call_ref, *cseq, Sender::of_event(event)) {
            ctx.state.mark_setup_cancelled(&call_ref, *cseq);
        }
    }

    let queued = || ctx.dispatcher.has_queue(&call_ref);
    let class = class_of(ctx, event, matched_client_txn, queued, res.initial_invite);
    let Some(class) = class else { return };
    // A new INVITE is judged unless it is a copy of a call already here (live,
    // or admitted and not born yet, on the same CSeq). The check and the offer
    // run with no await between them.
    let mut unborn = None;
    if class.is_new_call() {
        if let CallEvent::Sip { message, src, home, .. } = event {
            if let SipMessage::Request(req) = message.as_ref() {
                let unjudged = res.unrestored_copy;
                if !unjudged && admit::absorbs_retransmission(ctx, &call_ref, req).await {
                    return;
                }
                if !unjudged && !admit::is_copy(ctx, &call_ref, req) {
                    let from = (*src, *home, name_kept(event));
                    match admit::admit(ctx, &call_ref, req, from, class).await {
                        Some(hold) => unborn = Some(hold),
                        None => return,
                    }
                }
            }
        }
    }
    let admitted = unborn.is_some();
    if admitted {
        ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Admitted(&call_ref));
    }
    let length = ctx.config.call_control_timeout();
    let budget = if class.is_new_call() {
        SetupBudget::from_receipt(opened_at.unwrap_or_else(Instant::now), length)
            .with_start_bound(ctx.config.call_start_bound())
    } else if let Some(budget) = super::undecided::reask_budget(ctx, event) {
        budget
    } else {
        SetupBudget::NONE
    };
    let Some(event) = held.take() else { return };
    let turn = Turn {
        ctx: ctx.clone(),
        event,
        matched_client_txn,
        #[cfg(feature = "media")]
        keys: arrival.keys.clone(),
        res,
        class,
        unborn,
        budget,
    };
    let offer = ctx.dispatcher.offer(&call_ref, turn, class);
    if admitted && matches!(offer.outcome, Outcome::Queued) {
        admit::queued(ctx);
    }
    if offer.crossed_lifetime_cap {
        ctx.reaper.on_lifetime_cap(&call_ref);
    }
    if offer.hit_overflow_ceiling {
        ctx.reaper.on_overflow_ceiling(&call_ref);
    }
    if let Outcome::Discarded(discarded) = offer.outcome {
        let Discarded { item, why, owed } = discarded;
        let admitted = item.unborn.is_some();
        let event = held.insert(item.event);
        // A setup's CANCEL discarded behind its call's release reaches no
        // turn that would clear the mark it set above: it goes, unless an
        // INVITE still waits under it or the call is resident. One discarded
        // for want of room leaves it to the CANCEL queued before it.
        if matches!(why, Discard::Released(_))
            && matches!(event, CallEvent::Cancelled { in_dialog: false, .. })
            && !ctx.state.contains(&call_ref)
        {
            ctx.state.retain_setup_cancelled(&call_ref, |cseq| ctx.unborn.holds(&call_ref, cseq));
        }
        OwedAnswer::on(ctx, &call_ref).render(event, why, owed, admitted).await;
    }
}

/// The dispatch class of `event`, received for a call that has a queue as
/// `queued` states; an INVITE that `opens` no call, a copy of a replicated
/// call's, is a request of that call.
pub(super) fn class_of(
    ctx: &RouterCtx,
    event: &CallEvent,
    matched_client_txn: bool,
    queued: impl FnOnce() -> bool,
    opens: bool,
) -> Option<DispatchClass> {
    let class = DispatchClass::of(event, matched_client_txn)?;
    let class = match event {
        CallEvent::Sip { home, .. } if ctx.txn.is_over_connections(sip_txn::HomeId::new(*home)) => {
            class.received_once(event, queued())
        }
        _ => class,
    };
    Some(if class.is_new_call() && !opens { DispatchClass::InDialogInvite } else { class })
}

/// Meter `event`, a SIP message, by method or by method and status: each one
/// received is once.
pub(super) fn meter(ctx: &RouterCtx, event: &CallEvent) {
    let CallEvent::Sip { message, .. } = event else { return };
    match message.as_ref() {
        SipMessage::Request(req) => ctx.metrics.record_request(req.method().as_str()),
        SipMessage::Response(resp) => {
            ctx.metrics.record_response(resp.cseq().method().as_str(), resp.status())
        }
    }
}

/// Attribute the server transaction of the request `event` carries to
/// `call_ref`, the call it resolved to, when the transaction layer could not
/// ([`attributed_on_resolution`]), as the transaction layer attributes one
/// whose Request-URI names it: the self-release count (ADR-0014) and the
/// call's release then reach it. Queued to the layer before the request's
/// turn is offered, so the layer takes it ahead of every command that turn
/// and every turn offered after it send for the call. A turn queued before
/// it, a self-release notice's, may count the call's transactions first:
/// that count names the call's Call-IDs, and the layer counts the
/// transaction by its Call-ID until it is attributed; the watch the turn
/// re-arms holds on it the same way.
async fn attach_arrival(ctx: &RouterCtx, event: &CallEvent, call_ref: &str) {
    let CallEvent::Sip { message, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    if !attributed_on_resolution(req, !Sender::of_event(event).is_unknown()) {
        return;
    }
    if let Some(key) = sip_txn::ServerTxnKey::of(req) {
        let _ = ctx.txn.attach_server_to_call(key, call_ref).await;
    }
}

/// Answer `req`, an out-of-dialog OPTIONS from `src` on the home at place
/// `home`, from that home, with this node's health report, then take the
/// proxy's dead verdicts it carries. One requiring an option tag this stack
/// does not understand is answered 420 naming those tags (RFC 3261
/// §8.2.2.3), and its verdicts are not taken.
async fn answer_keepalive(ctx: &Arc<RouterCtx>, req: &SipRequest, (src, home): (SocketAddr, u8)) {
    let refused = sip_message::option_tags::not_understood(req);
    let resp = match &refused {
        Some(unsupported) => {
            build_420(req, unsupported, Some(ctx.stateless_tagger.for_request(req)))
        }
        None => build_options_health_response(
            &ctx.readiness,
            &ctx.overload,
            &ctx.stateless_tagger,
            req,
            &ctx.config.node_capabilities,
        ),
    };
    if let Ok(resp) = resp {
        let dest = super::reply_to::reply_to(&ctx.txn, req, (src, home));
        let _ = ctx.txn.send_response_on(resp, dest, sip_txn::HomeId::new(home)).await;
    }
    if refused.is_none() {
        super::dead_verdict::on_options(ctx, req);
    }
}

/// Relinquish the server transaction the layer opened for the request `event`
/// carries, sending nothing: another transaction answers it, or answered it.
pub(super) async fn relinquish_arrival(ctx: &RouterCtx, event: &CallEvent) {
    let CallEvent::Sip { message, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    if let Some(key) = sip_txn::ServerTxnKey::of(req) {
        let _ = ctx.txn.relinquish_server(key).await;
    }
}
