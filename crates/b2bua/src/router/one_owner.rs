//! One owner per call (ADR-0047 D1): a message a front proxy routes here for
//! a call another worker created, and no copy here serves, takes that call
//! over only once this node's own Backup flow from that worker confirms it
//! dead, or a verdict here already did and nothing was heard from it since.
//!
//! - While the flow hears the worker ([`Hearing::Heard`]), one leaving the
//!   membership set included, and no confirmation of its death is pending,
//!   the worker holds the call and the message is left to it ([`leave`]).
//! - Otherwise, and for a message that came on a connection however lately the worker
//!   was heard, while the flow runs, the message is held while the worker's
//!   death is asked of the flow ([`super::dead_verdict::confirm_routed`]), the
//!   pending confirmation of a proxy's verdict included, and taken in again
//!   once confirmed, or left to the worker once refuted.
//! - A call this node already took over, its Element authored here as acting
//!   backup, is served here: the worker's writes on it are a refused branch.
//! - A node that pulls no stream from the worker, the worker departed
//!   included, has nothing to confirm with and serves the message.
//!
//! Another worker's initial INVITE that copies no record here is judged by
//! the same hearing of that worker ([`super::foreign_copy`]).
//!
//! A message left to the worker is relayed to it unchanged ([`crate::relay`]),
//! or dropped where it cannot be (no cluster key, no SIP address known for the
//! worker, an envelope past the largest datagram), counted either way. The
//! server transaction the layer opened here for its request is relinquished
//! unanswered, so its copies reach the router again and are relayed in turn.
//!
//! What came on a connection comes here because the worker's own link is lost or the
//! worker reads dead, and nobody sends it again. It is not relayed, as an envelope names
//! no home: a request is refused with a `Retry-After`, which ends no dialog
//! (RFC 5057 §5.1), once the front proxy may read the worker alive again.

use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use sip_message::{Method, SipMessage, SipRequest};
use sip_txn::message_limit::answer_later;

use super::dead_verdict::{confirm_routed, confirming, peer_read_dead, Refuted, Routed};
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
/// flow is asked to confirm the primary dead.
pub(super) fn owner_of(ctx: &Arc<RouterCtx>, call_ref: &str, event: &CallEvent) -> Owner {
    if !matches!(event, CallEvent::Sip { .. })
        || ctx.state.contains(call_ref)
        || ctx.state.acted_as_backup(call_ref)
    {
        return Owner::Here;
    }
    let Some(primary) = call::call_ref_primary(call_ref) else { return Owner::Here };
    owner_by_hearing(ctx, primary, event, Refuted::Left)
}

/// Who serves `event`, a message of a call `primary` created and no copy here
/// serves, by how this node hears `primary` (module doc): [`Owner::Here`]
/// once `primary` reads dead here or no Backup flow from it runs. Holds it
/// while the Backup flow is asked to confirm `primary` dead; a refutation
/// then does with it what `refuted` says.
pub(super) fn owner_by_hearing(
    ctx: &Arc<RouterCtx>,
    primary: &str,
    event: &CallEvent,
    refuted: Refuted,
) -> Owner {
    if primary == ctx.config.self_ordinal || peer_read_dead(ctx, primary) {
        return Owner::Here;
    }
    let Some(streams) = &ctx.peer_streams else { return Owner::Here };
    let hearing = streams.hearing(primary);
    let asked = (primary, hearing == Hearing::Heard);
    let held = || confirm_routed(ctx, asked, Routed { event: event.clone(), refuted });
    match hearing {
        Hearing::NoFlow => Owner::Here,
        Hearing::Heard if !confirming(ctx, primary) && !came_on_a_connection(ctx, event) => {
            Owner::Primary(primary.to_string())
        }
        Hearing::Heard | Hearing::Unheard if held() => Owner::Held,
        Hearing::Heard | Hearing::Unheard => Owner::Primary(primary.to_string()),
    }
}

fn came_on_a_connection(ctx: &RouterCtx, event: &CallEvent) -> bool {
    let CallEvent::Sip { home, .. } = event else { return false };
    ctx.txn.is_over_connections(sip_txn::HomeId::new(*home))
}

/// Leave `event` to `primary`, the worker that holds its call: relayed to it,
/// else dropped, and its request let go here ([`let_go`]). One that came on a connection
/// is not relayed.
pub(super) async fn leave(ctx: &RouterCtx, event: &CallEvent, primary: &str) {
    let CallEvent::Sip { message, src, datagram, .. } = event else { return };
    if !came_on_a_connection(ctx, event) && relay(ctx, message, *src, datagram, primary).await {
        ctx.metrics.bump_routed_relayed();
    } else {
        ctx.metrics.bump_routed_dropped();
    }
    let_go(ctx, event).await;
}

/// Let go of the request `event` that no turn here answers: its unanswered server
/// transaction is relinquished, so its next copy is a new arrival. One that came on a
/// connection, which nobody sends again, is refused; an initial INVITE is not, as the
/// restored call answers it.
pub(super) async fn let_go(ctx: &RouterCtx, event: &CallEvent) {
    let CallEvent::Sip { message, src, home, .. } = event else { return };
    let SipMessage::Request(req) = message.as_ref() else { return };
    if req.method() == Method::Ack {
        return;
    }
    if came_on_a_connection(ctx, event) && !opens_a_dialog(req) {
        refuse(ctx, req, (*src, *home)).await;
        return;
    }
    if let Some(key) = sip_txn::ServerTxnKey::of(req) {
        let _ = ctx.txn.relinquish_unanswered_server(key).await;
    }
}

fn opens_a_dialog(req: &SipRequest) -> bool {
    req.method() == Method::Invite && req.to().tag().is_none()
}

/// Tell the sender of `req` to send it again later. A request whose lines no response can echo is left to its transaction's lifetime.
async fn refuse(ctx: &RouterCtx, req: &SipRequest, arrival: (std::net::SocketAddr, u8)) {
    let Ok(later) = answer_later(req, Some(ctx.stateless_tagger.for_request(req))) else { return };
    super::admit::send(&ctx.txn, later, req, arrival).await;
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
