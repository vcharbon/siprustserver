//! The panic boundary around the router's intake of one event (ADR-0051 §5):
//! what the loop does of it on its own task before the event's turn has it,
//! the park of the call it copies ([`BulkReclaim::park_ahead`]), its hold
//! behind the thaw fence and [`ingress`](super::ingress). A panic there costs
//! that event ([`super::lost_event`]), and the loop goes on. A loop every
//! event of which panics serves nothing, so [`PanicRun`] ends it, for the
//! host to see ([`crate::loops`]).

use std::any::Any;
use std::collections::HashSet;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use b2bua_sdk::event::CallEvent;
use futures_util::FutureExt;
use sip_message::SipMessage;
use tokio::time::Instant;

use super::bulk_reclaim::BulkReclaim;
use super::deferred_parks::DeferredParks;
use super::readmission::ReadmissionGate;
use super::resolve::resolve;
use super::thaw_hold::ThawHold;
use super::txn_event::Arrival;
use super::{ingress, lost_event, RouterCtx};

/// The calls in a row, an event of each panicking, that end the loop. A call
/// counts once however many of its events panic, so no call ends the loop the
/// others share; few enough that a loop broken under traffic ends within the
/// second.
const FATAL_CALLS_IN_A_ROW: usize = 32;

/// How far apart two panicked events of one run are at most, 64·T1: every
/// copy of what drew the first is spent by then (RFC 3261 §17.1.1.2,
/// §17.1.2.2).
const RUN_SPACING: Duration = Duration::from_millis(64 * sip_txn::timers::T1);

/// How the intake of an event ended.
pub(super) enum Intake {
    /// The event, a SIP message of a peer's, is queued, answered or dropped.
    Served,
    /// So is an out-of-dialog OPTIONS or an event of the node's own, or the
    /// thaw fence holds the event.
    Taken,
    /// The intake unwound with this panic, the event settled as lost.
    Panicked(Panicked),
}

/// A panic of the intake.
pub(super) struct Panicked {
    panic: Box<dyn Any + Send>,
    /// The call the event is of ([`call_of`]).
    call: Option<String>,
}

/// The bulk reclaim an event is taken in amid.
pub(super) struct Reclaiming<'a> {
    pub(super) bulk: &'a mut BulkReclaim,
    pub(super) readmission: &'a mut ReadmissionGate,
    pub(super) parks: &'a mut DeferredParks,
}

/// Take `event` in off the loop: the call whose INVITE it copies parked first,
/// held or refused in `thaw` while the fence holds its call, `None` for an
/// event the fence held before.
pub(super) async fn take(
    ctx: &Arc<RouterCtx>,
    event: CallEvent,
    arrival: Arrival,
    reclaiming: Reclaiming<'_>,
    thaw: Option<&mut ThawHold>,
) -> Intake {
    let Reclaiming { bulk, readmission, parks } = reclaiming;
    let mut served = matches!(event, CallEvent::Sip { .. }) && !ingress::is_keepalive(&event);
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
    match ended(ctx, taking, event, &arrival, Some(parks)).await {
        Some(panicked) => Intake::Panicked(panicked),
        None if served => Intake::Served,
        None => Intake::Taken,
    }
}

/// The panic of the intake that ended as `taking`, if it did, counted, and the
/// `event` it left with no turn settled as lost.
pub(super) async fn ended(
    ctx: &Arc<RouterCtx>,
    taking: Result<(), Box<dyn Any + Send>>,
    event: Option<CallEvent>,
    arrival: &Arrival,
    parks: Option<&DeferredParks>,
) -> Option<Panicked> {
    let panic = taking.err()?;
    ctx.metrics.bump_handler_panic();
    let call = event.as_ref().and_then(|event| call_of(ctx, event, arrival));
    match event {
        Some(event) => Box::pin(lost_event::settle(ctx, event, arrival, parks)).await,
        None => tracing::error!("the intake of an event panicked behind its queueing"),
    }
    Some(Panicked { panic, call })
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

/// The calls an event of which panicked since the loop last served a peer,
/// each panic at most [`RUN_SPACING`] behind the one before; the events no
/// call reads of count as one. A SIP message served ends the run; what a loop
/// that serves no peer still does leaves it as it stands: the answers to the
/// proxy's probes, and the events it raises itself, the verdicts a panic draws
/// among them. The clock is read on a panic alone.
#[derive(Default)]
pub(super) struct PanicRun {
    calls: HashSet<Option<String>>,
    last: Option<Instant>,
}

impl PanicRun {
    /// Note how an event's intake ended; the panic that makes the run
    /// [`FATAL_CALLS_IN_A_ROW`] long goes on.
    pub(super) fn note(&mut self, intake: Intake) {
        let Panicked { panic, call } = match intake {
            Intake::Served => return self.calls.clear(),
            Intake::Taken => return,
            Intake::Panicked(panicked) => panicked,
        };
        let now = Instant::now();
        if self.last.is_some_and(|last| now.duration_since(last) > RUN_SPACING) {
            self.calls.clear();
        }
        self.last = Some(now);
        self.calls.insert(call);
        if self.calls.len() >= FATAL_CALLS_IN_A_ROW {
            let calls_in_a_row = self.calls.len();
            tracing::error!(calls_in_a_row, "the router only panics: its loop ends");
            resume_unwind(panic);
        }
    }
}
