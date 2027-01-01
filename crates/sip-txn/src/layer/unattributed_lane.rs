//! Which of the owner's two outputs a request rides: the event queue, or the
//! unattributed lane ([`TransactionConfig::unattributed_lane`](crate::TransactionConfig))
//! when the layer runs one. The lane carries what can belong to no call this
//! element names, so a flood of it never takes the room, nor ages the queue,
//! that the requests of calls need. The owner is the lane's one sender: room
//! read before a request makes any state is room its event finds.

use std::sync::atomic::Ordering::Relaxed;

use sip_message::SipRequest;
use tokio::sync::mpsc;

use crate::attribution::names_no_call;
use crate::event::TransactionEvent;

use super::handled::Output;
use super::key::ServerTxnId;
use super::owner::Owner;
use super::stream_gate::{OnStream, Queued};

/// The output an inbound request's event rides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Lane {
    /// The event queue, every event's but the lanes'.
    Events,
    /// The unattributed lane.
    Unattributed,
    /// The keepalive lane.
    Keepalive,
}

/// How many places of the unattributed lane `lane` one authenticated peer takes at most,
/// or one connection where nobody is authenticated: a quarter, one at least. It carries
/// the calls of many, so a burst of them is no flood.
fn share(lane: &mpsc::Sender<Queued>) -> usize {
    lane.max_capacity().div_ceil(4)
}

impl Owner {
    /// The output of `req`, a request no transaction here holds: the keepalive
    /// lane for a [probe](Self::rides_keepalive_lane); the unattributed lane
    /// when the layer runs one and `req` names no call ([`names_no_call`]); else
    /// the event queue.
    pub(super) fn lane_of(&self, req: &SipRequest) -> Lane {
        if self.rides_keepalive_lane(req) {
            Lane::Keepalive
        } else if self.unattributed_tx.is_some() && names_no_call(req) {
            Lane::Unattributed
        } else {
            Lane::Events
        }
    }

    /// The output of the `Cancelled` of the INVITE server transaction `id`:
    /// the unattributed lane while that transaction is filed attributed to no
    /// call and its INVITE rode the lane, so the event stays behind the INVITE
    /// it cancels; else the event queue. The INVITE of an authenticated peer is
    /// filed so whatever call it states, and rides by what it states.
    pub(super) fn cancelled_lane(&self, id: ServerTxnId<'_>) -> Lane {
        let rode_aside = self.server(id).is_some_and(|txn| {
            let invite = txn.original_request.as_ref();
            self.files_unattributed(&txn.call_id, id)
                && invite.is_none_or(|invite| names_no_call(invite))
        });
        if self.unattributed_tx.is_some() && rode_aside {
            Lane::Unattributed
        } else {
            Lane::Events
        }
    }

    /// Whether a request riding `lane` may go on: `false` when the
    /// unattributed lane is full, or its sender's [share](share) of it, the
    /// request then dropped as a lost datagram
    /// is, before anything is made for it, and counted. The event queue
    /// always lets a request go on: its own discipline applies at the offer.
    pub(super) fn lane_has_room(&self, lane: Lane) -> bool {
        let is_full = |tx: &mpsc::Sender<Queued>| {
            let is_past_its_share = |on: &OnStream| !on.place.has_room_aside(share(tx));
            tx.capacity() == 0 || self.on_stream.as_ref().is_some_and(is_past_its_share)
        };
        let full = lane == Lane::Unattributed && self.unattributed_tx.as_ref().is_some_and(is_full);
        if full {
            self.metrics.unattributed_lane_drops.fetch_add(1, Relaxed);
        }
        !full
    }

    /// Offer a critical `event` to `lane`: [`emit_critical`](Self::emit_critical)
    /// on the event queue; on the unattributed lane, taken, or deferred when
    /// the lane is full, so it stays behind the request it follows. It is counted in
    /// its sender's share, which it may pass.
    pub(super) fn emit_critical_on(&mut self, lane: Lane, event: TransactionEvent) {
        match lane {
            Lane::Events | Lane::Keepalive => self.emit_critical(event),
            Lane::Unattributed => {
                self.done.handed_up = true;
                self.deferred_unattributed
                    .push_back(Queued::counted(event, self.on_stream.as_ref()));
                self.flush_deferred_unattributed();
            }
        }
    }

    /// Hand the lane the events deferred for want of its room, in order;
    /// `true` when none is left. A closed lane takes no more.
    pub(super) fn flush_deferred_unattributed(&mut self) -> bool {
        let Some(tx) = self.unattributed_tx.as_ref() else { return true };
        while let Some(queued) = self.deferred_unattributed.pop_front() {
            match tx.try_send(queued) {
                Ok(()) => self.event_ages.handled.entered(Output::Unattributed),
                Err(mpsc::error::TrySendError::Full(refused)) => {
                    self.deferred_unattributed.push_front(refused);
                    self.arm_event_retry();
                    return false;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => self.deferred_unattributed.clear(),
            }
        }
        true
    }

    /// Offer an ordinary `event` to `lane`: [`emit`](Self::emit) on the
    /// event queue, drop-newest and counted on the unattributed lane. `true`
    /// when the lane took the event.
    pub(super) fn emit_on(&mut self, lane: Lane, event: TransactionEvent) -> bool {
        if lane == Lane::Keepalive {
            return self.emit_keepalive(event);
        }
        let Some(tx) = self.unattributed_tx.as_ref().filter(|_| lane == Lane::Unattributed) else {
            return self.emit(event);
        };
        let queued = Queued::aside(event, self.on_stream.as_ref(), share(tx));
        let refused = match queued {
            None => true,
            Some(queued) => match tx.try_send(queued) {
                Ok(()) => {
                    self.event_ages.handled.entered(Output::Unattributed);
                    self.done.handed_up = true;
                    return true;
                }
                Err(refused) => matches!(refused, mpsc::error::TrySendError::Full(_)),
            },
        };
        if refused {
            self.metrics.unattributed_lane_drops.fetch_add(1, Relaxed);
        }
        false
    }
}
