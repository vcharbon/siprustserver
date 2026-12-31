//! The UPDATEs this stack answers itself rather than relaying (RFC 3311
//! §5.2): one that meets glare, one with no relayable peer dialog to ride, and
//! one that refreshes the session this stack runs with its sender.

use b2bua_sdk::model::{Match, RuleAction, RuleDefinition};

use super::core_rules::{ok, rule};

/// `update-glare` (RFC 3311 §5.2, `RuleContext::update_refusal`): 500 over
/// the sender's UPDATE awaiting its final, whatever the body; an offer draws
/// 500 over the sender's open INVITE offer and 491 over this stack's
/// (`open_offer`). Refused, it is never relayed. It outranks both answers of
/// an unready peer.
pub(super) fn update_glare() -> RuleDefinition {
    rule(
        "update-glare",
        &[
            "relay-update",
            "update-peer-unavailable",
            "offerless-update-answered-locally",
            "session-refresh-answered-locally",
        ],
        Match::request().method("UPDATE").filter(|ctx| ctx.update_refusal().is_some()),
        |ctx| {
            let refusal = ctx.update_refusal()?;
            ok(vec![RuleAction::RefuseGlare { refusal }])
        },
    )
}

/// `update-peer-unavailable` — an UPDATE whose peer side is not relayable
/// (`RuleContext::peer_relay_ready`, the relay executor's own resolver): no
/// peer leg, a peer leg a failure ended while its `/call/failure` reroute is
/// pending, or a replacement leg holding no dialog yet. Relayed, it would be
/// dropped or fired into a dead dialog. An UPDATE with a body, or one meeting
/// a request of this stack's pending on its dialog, is answered 491 Request
/// Pending (RFC 5407 §3.1), and its sender retries once the peer settles. A
/// SERVICE_LAYER rule may out-rank it and own the policy. An early peer
/// dialog is relayable (RFC 3311 §5.1) and never matches.
pub(super) fn update_peer_unavailable() -> RuleDefinition {
    rule(
        "update-peer-unavailable",
        &["relay-update"],
        Match::request().method("UPDATE").filter(|ctx| !ctx.peer_relay_ready()),
        |_ctx| {
            ok(vec![RuleAction::Respond {
                status: 491,
                reason: "Request Pending".into(),
                body: vec![],
                content_type: None,
            }])
        },
    )
}

/// `offerless-update-answered-locally` — a bodyless UPDATE with no relayable
/// peer and no request this stack sent on its dialog awaiting its final: a
/// target refresh crossing nothing (RFC 3311 §5.1), answered 200 here with
/// this face's Contact. 491 names a pending request of the UAS's (RFC 3261
/// §21.4.27), and this UPDATE meets none.
pub(super) fn offerless_update_answered_locally() -> RuleDefinition {
    rule(
        "offerless-update-answered-locally",
        &["relay-update", "update-peer-unavailable"],
        Match::request().method("UPDATE").filter(|ctx| {
            !ctx.peer_relay_ready()
                && !ctx.sent_request_pending()
                && ctx.request().is_some_and(|r| r.body().is_empty())
        }),
        |_ctx| ok(vec![respond_ok()]),
    )
}

/// `session-refresh-answered-locally`: a bodyless UPDATE in the session this
/// stack runs a timer on with its sender (ADR-0094) refreshes that leg alone,
/// so it is answered 200 here, the other party reached or not, serving UPDATE
/// or not. The 2xx states the timer as the turn lands.
pub(super) fn session_refresh_answered_locally() -> RuleDefinition {
    rule(
        "session-refresh-answered-locally",
        &["relay-update", "update-peer-unavailable", "offerless-update-answered-locally"],
        Match::request().method("UPDATE").filter(|ctx| {
            let timer = ctx.source_leg().and_then(|leg| leg.session_timer.as_ref());
            timer.is_some_and(|timer| timer.running.is_some())
                && ctx.request().is_some_and(|r| r.body().is_empty())
        }),
        |_ctx| ok(vec![respond_ok()]),
    )
}

/// A bare 200 to the current request.
fn respond_ok() -> RuleAction {
    RuleAction::Respond { status: 200, reason: "OK".into(), body: vec![], content_type: None }
}
