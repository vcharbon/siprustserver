//! The panic boundary around the router's intake of one event (ADR-0051 §5):
//! what the loop does of it on its own task before the event's turn has it,
//! the park of the call it copies ([`BulkReclaim::park_ahead`]), its hold
//! behind the thaw fence and [`ingress`](super::ingress). A panic there costs
//! that event ([`super::lost_event`]), and the loop goes on. A loop every
//! event of which panics serves nothing, so [`PanicRun`] ends it, for the
//! host to see ([`crate::loops`]).

use std::any::Any;
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use futures_util::FutureExt;

use super::bulk_reclaim::BulkReclaim;
use super::deferred_parks::DeferredParks;
use super::readmission::ReadmissionGate;
use super::thaw_hold::ThawHold;
use super::txn_event::Arrival;
use super::{ingress, lost_event, RouterCtx};

/// The panicked events in a row that end the loop: more than the copies of
/// two transactions that panic on every one (RFC 3261 §17.1.2.2: 11 of a
/// request in 64·T1), so no two peers end a node quiet but for them, and few
/// enough that a loop broken under traffic ends within the second.
const FATAL_IN_A_ROW: u32 = 32;

/// How the intake of an event ended.
pub(super) enum Intake {
    /// The event was an out-of-dialog OPTIONS, whatever became of it.
    Keepalive,
    /// The event is queued, held, answered or dropped.
    Taken,
    /// The intake unwound with this panic, the event settled as lost.
    Panicked(Box<dyn Any + Send>),
}

/// The bulk reclaim an event is taken in amid.
pub(super) struct Reclaiming<'a> {
    pub(super) bulk: &'a mut BulkReclaim,
    pub(super) readmission: &'a mut ReadmissionGate,
    pub(super) parks: &'a mut DeferredParks,
}

/// Take `event` in off the loop: the call whose INVITE it copies parked first,
/// held in `thaw` while the fence holds its call, `None` for an event the
/// fence held before.
pub(super) async fn take(
    ctx: &Arc<RouterCtx>,
    event: CallEvent,
    arrival: Arrival,
    reclaiming: Reclaiming<'_>,
    thaw: Option<&mut ThawHold>,
) -> Intake {
    let Reclaiming { bulk, readmission, parks } = reclaiming;
    let keepalive = ingress::is_keepalive(&event);
    let mut event = Some(event);
    let taking = AssertUnwindSafe(async {
        if let Some(event) = &event {
            bulk.park_ahead(ctx, event, readmission, parks).await;
        }
        if let Some(thaw) = thaw {
            thaw.take(ctx, &mut event, arrival);
        }
        ingress::judge(ctx, &mut event, arrival, Some(parks)).await;
    })
    .catch_unwind()
    .await;
    let intake = ended(ctx, taking, event, arrival, Some(parks)).await;
    if keepalive {
        Intake::Keepalive
    } else {
        intake
    }
}

/// How the intake that ended as `taking` did ends, a panic counted and the
/// `event` it left with no turn settled as lost.
pub(super) async fn ended(
    ctx: &Arc<RouterCtx>,
    taking: Result<(), Box<dyn Any + Send>>,
    event: Option<CallEvent>,
    arrival: Arrival,
    parks: Option<&DeferredParks>,
) -> Intake {
    let Err(panic) = taking else { return Intake::Taken };
    ctx.metrics.bump_handler_panic();
    match event {
        Some(event) => Box::pin(lost_event::settle(ctx, event, arrival, parks)).await,
        None => tracing::error!("the intake of an event panicked behind its queueing"),
    }
    Intake::Panicked(panic)
}

/// The panicked events in a row the loop took last. An out-of-dialog OPTIONS
/// leaves the run as it stands: the proxy's probes answer on a loop that
/// serves nothing else.
#[derive(Default)]
pub(super) struct PanicRun(u32);

impl PanicRun {
    /// Note how an event's intake ended; the panic that makes the run
    /// [`FATAL_IN_A_ROW`] long goes on.
    pub(super) fn note(&mut self, intake: Intake) {
        match intake {
            Intake::Keepalive => {}
            Intake::Taken => self.0 = 0,
            Intake::Panicked(panic) => {
                self.0 += 1;
                if self.0 >= FATAL_IN_A_ROW {
                    tracing::error!(in_a_row = self.0, "the router only panics: its loop ends");
                    resume_unwind(panic);
                }
            }
        }
    }
}
