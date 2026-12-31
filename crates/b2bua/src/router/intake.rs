//! The panic boundary around the router's intake of one event (ADR-0051 §5):
//! what the loop does of it on its own task before the event's turn has it,
//! the park of the call it copies ([`BulkReclaim::park_ahead`]), its hold
//! behind the thaw fence and [`ingress`](super::ingress). A panic there costs
//! that event ([`super::lost_event`]), and the loop goes on. A loop every
//! event of which panics serves nothing, so the [`PanicRun`] ends it, for the
//! host to see ([`crate::loops`]).

use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use futures_util::FutureExt;
use shared_loop::{Handled, PanicRun};
use sip_message::SipMessage;

use super::bulk_reclaim::BulkReclaim;
use super::deferred_parks::DeferredParks;
use super::readmission::ReadmissionGate;
use super::resolve::resolve;
use super::thaw_hold::ThawHold;
use super::txn_event::Arrival;
use super::{ingress, lost_event, RouterCtx};

/// What the loop holds as an event is taken in: the bulk reclaim, and the run
/// of panics the event's intake is noted in.
pub(super) struct Amid<'a> {
    pub(super) bulk: &'a mut BulkReclaim,
    pub(super) readmission: &'a mut ReadmissionGate,
    pub(super) parks: &'a mut DeferredParks,
    pub(super) panics: &'a mut PanicRun,
}

/// Take `event` in off the loop: the call whose INVITE it copies parked first,
/// held or refused in `thaw` while the fence holds its call, `None` for an
/// event the fence held before. Only a SIP message of a peer's shows a call
/// served: not an out-of-dialog OPTIONS, an event of the node's own or one the
/// fence holds.
pub(super) async fn take(
    ctx: &Arc<RouterCtx>,
    event: CallEvent,
    arrival: Arrival,
    amid: Amid<'_>,
    thaw: Option<&mut ThawHold>,
) {
    let Amid { bulk, readmission, parks, panics } = amid;
    let mut served = matches!(event, CallEvent::Sip { .. }) && !ingress::is_keepalive(&event);
    let of_call = (served && panics.is_on()).then(|| call_of(ctx, &event, &arrival)).flatten();
    let mut event = Some(event);
    let taking = AssertUnwindSafe(async {
        if let Some(event) = &event {
            bulk.park_ahead(ctx, event, readmission, parks);
        }
        let refused = thaw.and_then(|thaw| thaw.take(ctx, &mut event, &arrival));
        served &= event.is_some();
        let Some(refused) = refused else {
            return ingress::judge(ctx, &mut event, &arrival, Some(parks)).await;
        };
        if let Some(event) = &event {
            ingress::meter(ctx, event);
            refused.answer(ctx, event).await;
        }
    })
    .catch_unwind()
    .await;
    let handled = match ended(ctx, taking, event, &arrival, Some(parks)).await {
        Some(panicked) => panicked,
        None if served => Handled::Served,
        None => Handled::Taken,
    };
    panics.note(handled, || of_call);
}

/// The panic of the intake that ended as `taking`, if it did, counted, and the
/// `event` it left with no turn settled as lost.
pub(super) async fn ended(
    ctx: &Arc<RouterCtx>,
    taking: Result<(), Box<dyn Any + Send>>,
    event: Option<CallEvent>,
    arrival: &Arrival,
    parks: Option<&DeferredParks>,
) -> Option<Handled> {
    let panic = taking.err()?;
    ctx.metrics.bump_handler_panic();
    let call = event.as_ref().and_then(|event| call_of(ctx, event, arrival));
    match event {
        Some(event) => Box::pin(lost_event::settle(ctx, event, arrival, parks)).await,
        None => tracing::error!("the intake of an event panicked behind its queueing"),
    }
    Some(Handled::Panicked { panic, call })
}

/// The call `event` is of: the `callRef` it resolves to, or a SIP message's
/// Call-ID when it resolves to none or its resolving panics.
fn call_of(ctx: &RouterCtx, event: &CallEvent, arrival: &Arrival) -> Option<String> {
    let resolving = AssertUnwindSafe(|| resolve(ctx, event, arrival.sent_for()).call_ref);
    let call_ref = catch_unwind(resolving).ok().flatten();
    call_ref.or_else(|| {
        let CallEvent::Sip { message, .. } = event else { return None };
        let call_id = match message.as_ref() {
            SipMessage::Request(req) => req.call_id(),
            SipMessage::Response(resp) => resp.call_id(),
        };
        Some(call_id.as_str().to_string())
    })
}
