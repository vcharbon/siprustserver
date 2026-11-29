//! One owner per call (ADR-0047 D1): a message a front proxy routes here for
//! a call another worker created, and no copy here serves, takes that call
//! over only once this node's own Backup flow from that worker confirms it
//! dead, or a verdict here already did and nothing was heard from it since.
//!
//! - While the flow hears the worker ([`Hearing::Heard`]), one leaving the
//!   membership set included, and no confirmation of its death is pending,
//!   the worker holds the call and the message is left to it ([`leave`]).
//! - Otherwise, while the flow runs, the message is held while the worker's
//!   death is asked of the flow ([`super::dead_verdict::confirm_routed`]), the
//!   pending confirmation of a proxy's verdict included, and taken in again
//!   once confirmed, or left to the worker once refuted. The server
//!   transaction a held INVITE opened here sends no 100 while it waits, so
//!   a caller hears one, the worker's once relayed; taken in again, it owes
//!   its 100 within the §17.2.1 bound from then.
//! - A call this node already took over, its Element authored here as acting
//!   backup, is served here: the worker's writes on it are a refused branch.
//! - A node that pulls no stream from the worker, the worker departed
//!   included, has nothing to confirm with and serves the message.
//!
//! A message left to the worker is relayed to it unchanged ([`crate::relay`]),
//! or dropped where it cannot be (no cluster key, no SIP address known for the
//! worker, an envelope past the largest datagram), counted either way. The
//! server transaction the layer opened here for its request is relinquished
//! unanswered, so its copies reach the router again and are relayed in turn.

use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use sip_message::{Method, SipMessage};

use super::dead_verdict::{confirm_routed, confirming, primary_read_dead};
use super::RouterCtx;
use crate::relay::envelope;
use crate::repl::Hearing;

/// Whether this node serves `event`, a message for `call_ref`, or leaves it to
/// the call's primary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Owner {
    /// This node serves it: its own call, a copy here, a timer or internal
    /// event, or a primary confirmed dead.
    Here,
    /// The call's primary, this ordinal, holds it: the message is left to it.
    Primary(String),
    /// The message waits on the confirmation of the primary's death.
    Held,
}

/// Who serves `event` for `call_ref` (module doc). Holds it while the Backup
/// flow is asked to confirm the primary dead; the 100 of the INVITE
/// transaction it opened is held first, ahead of the confirmation's end.
pub(super) async fn owner_of(ctx: &Arc<RouterCtx>, call_ref: &str, event: &CallEvent) -> Owner {
    if !matches!(event, CallEvent::Sip { .. })
        || ctx.state.contains(call_ref)
        || ctx.state.acted_as_backup(call_ref)
    {
        return Owner::Here;
    }
    let Some(primary) = call::call_ref_primary(call_ref) else { return Owner::Here };
    if primary == ctx.config.self_ordinal || primary_read_dead(ctx, call_ref) {
        return Owner::Here;
    }
    let Some(streams) = &ctx.peer_streams else { return Owner::Here };
    match streams.hearing(primary) {
        Hearing::NoFlow => return Owner::Here,
        Hearing::Heard if !confirming(ctx, primary) => return Owner::Primary(primary.to_string()),
        Hearing::Heard | Hearing::Unheard => {}
    }
    if let Some(invite) = invite_of(event) {
        let _ = ctx.txn.hold_trying(invite).await;
    }
    if confirm_routed(ctx, primary, event.clone()) {
        Owner::Held
    } else {
        Owner::Primary(primary.to_string())
    }
}

/// Take `event`, a message held on its primary's confirmed death, in again
/// here: the 100 its in-dialog INVITE transaction held is owed within its
/// §17.2.1 bound from now. An initial INVITE's bound stays the router's to arm
/// (ADR-0070).
pub(super) async fn take_in(ctx: &RouterCtx, event: CallEvent) {
    if let Some(reinvite) = invite_of(&event).filter(|invite| invite.to().tag().is_some()) {
        let _ = ctx.txn.arm_trying(reinvite).await;
    }
    let _ = ctx.reentry_tx.send(event);
}

/// The INVITE request `event` carries, if it carries one.
fn invite_of(event: &CallEvent) -> Option<&sip_message::SipRequest> {
    let CallEvent::Sip { message, .. } = event else { return None };
    match message.as_ref() {
        SipMessage::Request(req) if req.method() == Method::Invite => Some(req),
        _ => None,
    }
}

/// Leave `event` to `primary`, the worker that holds its call: relayed to it,
/// else dropped, and the unanswered server transaction its request opened
/// here relinquished.
pub(super) async fn leave(ctx: &RouterCtx, event: &CallEvent, primary: &str) {
    let CallEvent::Sip { message, src, datagram } = event else { return };
    if relay(ctx, message, *src, datagram, primary).await {
        ctx.metrics.bump_routed_relayed();
    } else {
        ctx.metrics.bump_routed_dropped();
    }
    let SipMessage::Request(req) = message.as_ref() else { return };
    if req.method() == Method::Ack {
        return;
    }
    if let Some(key) = sip_txn::ServerTxnKey::of(req) {
        let _ = ctx.txn.relinquish_unanswered_server(key).await;
    }
}

/// Send `datagram`, `message` as received from `src`, to `primary`'s SIP
/// address in an envelope; whether it left.
async fn relay(
    ctx: &RouterCtx,
    message: &SipMessage,
    src: std::net::SocketAddr,
    datagram: &[u8],
    primary: &str,
) -> bool {
    let (Some(key), Some(streams)) = (&ctx.config.cluster_key, &ctx.peer_streams) else {
        return false;
    };
    let Some(to) = streams.peer_sip_addr(primary) else { return false };
    let Some(sealed) = envelope::seal(key, primary, src, datagram) else { return false };
    if sealed.len() > sip_net::max_udp_payload(to) {
        return false;
    }
    ctx.txn.send_raw(message.call_id().as_str(), sealed, to).await.is_ok()
}
