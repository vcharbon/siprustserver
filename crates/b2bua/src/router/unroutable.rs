//! An event that resolved to no call: the answer RFC 3261 owes the peer, and
//! its accounting in classes that never overlap.
//!
//! - A wire request other than ACK is one a peer waits on, and draws
//!   [`refusal`] (`b2bua_unroutable_refused_total{method,code}`), sent as a
//!   stateless UAS sends it (RFC 3261 §8.2.7, [`send_no_call_answer`]): no
//!   transaction absorbs a copy, so each copy reaches the router, draws the
//!   same answer and counts again.
//! - A PRACK a released call still answers draws 200 instead, and so does
//!   each copy of it ([`super::late_prack`]); `b2bua_late_prack_answered_total`
//!   counts each PRACK transaction once, its copies not.
//! - An ACK or a response is owed nothing and is dropped
//!   (`b2bua_unroutable_dropped_total{kind}`).
//! - This node's own event — a client transaction released from its call
//!   (ADR-0034) reaching Timer B/F — crossed no wire and leaves no peer
//!   waiting (`b2bua_unroutable_internal_total{event,method}`).
//!
//! A request whose dialog lookup failed is no miss: it fails closed with the
//! keyed path's 500 (ADR-0023) and counts as a store fault, not here.
//!
//! Every event also lands in [`crate::lifecycle::UnroutableWaves`], so the log
//! names each class, why it resolved to nothing and one real example.

use std::net::SocketAddr;

use sip_ids::TurnIds;
use sip_message::{Method, SipMessage, SipRequest, SipResponse};
use sip_txn::HomeId;

use super::reply_to::reply_to;
use super::responses::{build_405, build_481, build_501, build_unborn_503};
use super::store_fault_gate::refuse_on_store_fault;
use super::RouterCtx;
use crate::repl::ReadinessState;
use crate::store::{partition_of, PartitionRole, StoreFaultPoint};
use b2bua_sdk::event::CallEvent;

/// How the dialog lookups that found no call ended.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Lookup {
    /// Every read answered: the event names no call here.
    Answered,
    /// A store read failed: whether a call exists is unknown.
    Failed,
}

/// Why a request resolved to no call: `resolve` read no `callRef` in its
/// Request-URI and found no dialog index entry (nor, for a tagged request or a
/// CANCEL, a replica index entry).
const REQUEST_REASON: &str = "no-ruri-callref-no-index";
/// Why a response resolved to no call: no `cr` in its top Via and no dialog
/// index entry.
const RESPONSE_REASON: &str = "no-via-cr-no-index";
/// Why a transaction timeout resolved to no call: the release of its call
/// took the transaction off the call's books.
const RELEASED_TXN_REASON: &str = "txn-released-from-call";

/// Answer, count and log `event`, which resolved to no call; `lookup` says
/// whether the lookups that found none all answered.
pub(super) async fn on_unroutable(ctx: &RouterCtx, event: &CallEvent, lookup: Lookup) {
    match event {
        CallEvent::Sip { message, src, home, .. } => match message.as_ref() {
            SipMessage::Request(req) => {
                let probe = ctx.store_faults.check(StoreFaultPoint::LiveInDialog);
                if lookup == Lookup::Failed || probe.is_err() {
                    refuse_on_store_fault(ctx, req, (*src, *home), None).await;
                } else {
                    on_request(ctx, req, (*src, *home)).await;
                }
            }
            SipMessage::Response(resp) => {
                let kind = status_class(resp.status());
                ctx.metrics.record_unroutable_dropped(&kind);
                ctx.unroutable_waves.record(
                    &format!("wire:{kind}"),
                    RESPONSE_REASON,
                    format!(
                        "call_id={} cseq_method={} src={src}",
                        resp.call_id().as_str(),
                        resp.cseq().method()
                    ),
                );
            }
        },
        CallEvent::Timeout { branch, method, destination, .. } => {
            let method = method.as_deref().map(Method::from_wire);
            let token = method.as_ref().map_or("", Method::as_str);
            ctx.metrics.record_unroutable_internal("timeout", token);
            let dest = destination.map_or_else(|| "-".to_string(), |d| d.to_string());
            let class = method.as_ref().map_or("", wave_label);
            ctx.unroutable_waves.record(
                &format!("internal:timeout:{class}"),
                RELEASED_TXN_REASON,
                format!("method={token} branch={branch} dest={dest}"),
            );
        }
        // `resolve` names a call for every other event kind; one reaching here
        // is still this node's own and counted as such.
        other => {
            ctx.metrics.record_unroutable_internal(other.kind(), "");
            ctx.unroutable_waves.record(
                &format!("internal:{}", other.kind()),
                "no-call-ref",
                String::new(),
            );
        }
    }
}

/// A copy of the caller's initial INVITE of a call whose bulk park was
/// deferred, the call gone by the copy's turn, draws the bare 503 of a caller
/// never answered (ADR-0022 X2/X3) on the transaction the copy kept, from
/// the home it arrived on, its To-tag `minted`: a request with no To-tag is
/// in no dialog (RFC 3261 §12.2.2).
pub(super) async fn answer_gone_copy(ctx: &RouterCtx, event: &CallEvent, minted: String) {
    let CallEvent::Sip { message, src, home, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    let advertisement = &ctx.config.minted_final_advertisement;
    if let Ok(answer) = build_unborn_503(req, minted, advertisement) {
        answer_from(ctx, answer, req, (*src, *home)).await;
    }
}

/// Send `answer` to `req`, from `src` on the home at place `home`, through
/// its server transaction, from that home.
async fn answer_from(
    ctx: &RouterCtx,
    answer: SipResponse,
    req: &SipRequest,
    (src, home): (SocketAddr, u8),
) {
    let _ = ctx.txn.send_response_on(answer, reply_to(req, src), HomeId::new(home)).await;
}

/// A request for a vanished call draws the 200 of a PRACK its released call
/// still answers ([`super::late_prack::answer`]), else the answer a request
/// naming no call is owed ([`refusal`]), its To-tag drawn from the turn's
/// `ids`; a final to an INVITE draws what an unknown dialog owes it
/// ([`super::unheld::answer`]); an ACK or any other response draws nothing.
pub(super) async fn answer_vanished(ctx: &RouterCtx, event: &CallEvent, ids: &mut TurnIds) {
    if let CallEvent::Sip { message, src, home, .. } = event {
        match message.as_ref() {
            SipMessage::Request(req) => {
                let answer = super::late_prack::answer(ctx, req)
                    .or_else(|| refusal(ctx, req, || ids.new_tag()));
                if let Some(answer) = answer {
                    answer_from(ctx, answer, req, (*src, *home)).await;
                }
            }
            SipMessage::Response(resp) => {
                super::unheld::answer(ctx, resp, (*src, *home), ids).await
            }
        }
    }
}

/// A request whose `callRef` names no call here, or an earlier incarnation of
/// the one it names, every read having answered: the 200 of a PRACK its
/// released call still answers, through its transaction while one holds it
/// ([`super::late_prack::answer`]), else the answer a request
/// naming no call is owed ([`refusal`]), sent by [`send_no_call_answer`]; a
/// final to an INVITE draws what an unknown dialog owes it
/// ([`super::unheld::answer`]), its ACK drawn from the turn's `ids`; an ACK or
/// any other response draws nothing.
pub(super) async fn answer_no_call(ctx: &RouterCtx, event: &CallEvent, ids: &mut TurnIds) {
    let CallEvent::Sip { message, src, home, .. } = event else { return };
    match message.as_ref() {
        SipMessage::Request(req) => {
            if let Some(answer) = super::late_prack::answer(ctx, req) {
                answer_from(ctx, answer, req, (*src, *home)).await;
            } else if let Some(answer) = refusal(ctx, req, || stateless_tag(ctx, req)) {
                send_no_call_answer(ctx, req, answer, (*src, *home)).await;
            }
        }
        SipMessage::Response(resp) => super::unheld::answer(ctx, resp, (*src, *home), ids).await,
    }
}

/// Whether `event`, a request whose `call_ref` names this node the call's
/// primary and finds no call here, is left unanswered: the node has not yet
/// read ready, so its bootstrap may still reclaim the call (ADR-0055 §8). Its
/// server transaction is relinquished, so the sender's next copy reaches the
/// reclaimed call; a 481 would end the sender's dialog alone.
pub(super) async fn left_for_the_reclaim(
    ctx: &RouterCtx,
    call_ref: &str,
    event: &CallEvent,
) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Request(req) = message.as_ref() else { return false };
    let own = partition_of(&ctx.config.self_ordinal, call_ref).0 == PartitionRole::Primary;
    if !own || ctx.readiness.state() != ReadinessState::NotReady {
        return false;
    }
    if let Some(key) = sip_txn::ServerTxnKey::of(req) {
        let _ = ctx.txn.relinquish_unanswered_server(key).await;
    }
    true
}

/// Send `answer` to `req`, from `src` on the home at place `home`, a request
/// naming no call here, from that home, as a stateless UAS sends it (RFC
/// 3261 §8.2.7): the request's transaction leaves with no trace, so neither
/// it nor a copy of it holds state or counts against new-call admission, and
/// each copy draws `answer` again. A tagged INVITE keeps its transaction
/// while a takeover may be in progress here
/// ([`TakeoverWindow`](super::takeover_window::TakeoverWindow)): a copy of
/// it may yet resolve to a replica the takeover serves, and the caller would
/// hold two finals.
async fn send_no_call_answer(
    ctx: &RouterCtx,
    req: &SipRequest,
    answer: SipResponse,
    (src, home): (SocketAddr, u8),
) {
    let reinvite = req.method() == Method::Invite && req.to().tag().is_some();
    if reinvite && ctx.takeover_window.open() {
        answer_from(ctx, answer, req, (src, home)).await;
    } else {
        let dest = reply_to(req, src);
        let _ = ctx.txn.send_stateless_response_on(answer, dest, HomeId::new(home)).await;
    }
}

/// The To-tag a request with none draws when answered statelessly: derived
/// from the request, so every copy draws the same one (RFC 3261 §8.2.7).
fn stateless_tag(ctx: &RouterCtx, req: &SipRequest) -> String {
    ctx.stateless_tagger.for_request(req).0
}

/// Answer and count `req`, from `src` on the home at place `home`, a request
/// naming no call here, from that home.
async fn on_request(ctx: &RouterCtx, req: &SipRequest, (src, home): (SocketAddr, u8)) {
    if let Some(answer) = super::late_prack::answer(ctx, req) {
        answer_from(ctx, answer, req, (src, home)).await;
        return;
    }
    let method = req.method().as_str();
    let class = wave_label(req.method());
    let sample = format!("method={method} call_id={} src={src}", req.call_id().as_str());
    match refusal(ctx, req, || stateless_tag(ctx, req)) {
        Some(answer) => {
            let code = answer.status();
            send_no_call_answer(ctx, req, answer, (src, home)).await;
            ctx.metrics.record_unroutable_refused(method, code);
            ctx.unroutable_waves.record(&format!("wire:{class}:{code}"), REQUEST_REASON, sample);
        }
        None => {
            ctx.metrics.record_unroutable_dropped(method);
            ctx.unroutable_waves.record(&format!("wire:{class}"), REQUEST_REASON, sample);
        }
    }
}

/// A method's label in an unroutable wave's class: its canonical name, or
/// `other` for an extension method, so a peer cannot mint wave classes; the
/// token itself goes in the sample.
fn wave_label(method: &Method) -> &str {
    match method {
        Method::Other(_) => "other",
        known => known.as_str(),
    }
}

/// The answer a request naming no call here is owed; `None` for an ACK, which
/// draws no response (RFC 3261 §17.1.1.3).
///
/// - A To-tag names a dialog this node does not hold: 481 whatever the method
///   (§12.2.2), the answer that ends the peer's dialog (§12.2.1.2).
/// - A CANCEL matching no INVITE: 481 (§9.2), its To echoed when tagged
///   (§8.2.6.2), else under the tag the transaction layer binds from the
///   INVITE's final, so none is chosen here.
/// - Any other untagged request, under a To-tag minted here (§8.2.6.2): 481
///   for a method in the node's `Allow` (a BYE, §15.1.2); 501 for a method
///   this stack does not recognise (§21.5.2), an extension method the node's
///   `Allow` does not list; else 405 with `Allow` (§8.2.1). Methods compare
///   case-sensitively (§7.1).
///
/// A request whose lines no response can echo draws none, as an ACK. `mint`
/// draws the minted To-tag: the turn's own source for an answer through a
/// transaction, one derived from the request for an answer sent statelessly.
pub(super) fn refusal(
    ctx: &RouterCtx,
    req: &SipRequest,
    mint: impl FnOnce() -> String,
) -> Option<SipResponse> {
    let method = req.method();
    if method == Method::Ack {
        return None;
    }
    if req.to().tag().is_some() || method == Method::Cancel {
        return build_481(req, None).ok();
    }
    let minted = mint();
    let caps = &ctx.config.node_capabilities;
    let allowed = caps.allow().map(|a| a.iter().any(|m| m == method.as_str()));
    match allowed {
        Some(true) => build_481(req, Some(&minted)),
        _ if matches!(method, Method::Other(_)) => build_501(req, Some(&minted)),
        Some(false) => build_405(req, Some(&minted), &caps.allow_text().unwrap_or_default()),
        None => build_481(req, Some(&minted)),
    }
    .ok()
}

/// A response's status class (`1xx` … `6xx`).
fn status_class(status: u16) -> String {
    format!("{}xx", status / 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every extension method shares one wave class label.
    #[test]
    fn an_extension_method_mints_no_wave_class() {
        assert_eq!(wave_label(&Method::from_wire("X1")), "other");
        assert_eq!(wave_label(&Method::from_wire("X2")), "other");
        assert_eq!(wave_label(&Method::Bye), "BYE");
    }
}
