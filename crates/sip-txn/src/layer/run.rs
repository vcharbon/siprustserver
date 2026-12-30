//! The owner task's loop: one `select!` per turn over forgets, messages
//! no connection opened for, commands, due
//! timers, the safety-net sweep and inbound packets, each turn stamped on the
//! owner's [`LoopPulse`] from the instant it takes work until it waits again.

use std::sync::Arc;

use sip_net::UdpPacket;
use tokio::sync::mpsc;
use tokio_util::time::DelayQueue;

use crate::pulse::LoopPulse;
use crate::timers::{ms, TXN_SWEEP_INTERVAL};

use super::handle::{Command, Forget};
use super::home::{HomeId, Homes};
use super::owner::Owner;
use super::stream_gate::{Intake, OnStream};
use super::txn::Timer;
use super::unreached::Unreached;

/// The next expired timer; `None` once `q` is empty. Only awaited while `q` is
/// non-empty — an empty `DelayQueue` resolves `poll_expired` to `Ready(None)`
/// at once, which would busy-spin `select!`, so the call site guards with
/// `if !timers.is_empty()`.
async fn next_expired(q: &mut DelayQueue<Timer>) -> Option<Timer> {
    std::future::poll_fn(|cx| q.poll_expired(cx)).await.map(|e| e.into_inner())
}

/// What one turn of the loop took.
enum Work {
    Forget(Forget),
    Unreached(Unreached),
    Command(Command),
    Timer(Timer),
    Sweep,
    Packet(UdpPacket, HomeId),
}

/// Run the owner until every handle drops or the endpoint of a home closes.
/// Each turn polls in order (`biased`): a forget, so a retransmission read after it meets
/// no transaction, then what could not be sent, commands, due timers and the sweep, packets last. Every
/// arm spends a unit of the cooperative budget per item, so a packet flood ends
/// the poll every 128 items and never starves the arms above it.
/// A backlog of N due timers, which only packets refill, delays a packet read by ⌈N/128⌉ polls.
/// ADR-0057 §6. A packet is handled tagged with the home it arrived on. One of a
/// connection waits there while the event queue has no room for it.
pub(super) async fn run(
    mut owner: Owner,
    mut homes: Homes,
    mut cmd_rx: mpsc::Receiver<Command>,
    mut forget_rx: mpsc::UnboundedReceiver<Forget>,
    mut unreached_rx: mpsc::UnboundedReceiver<Unreached>,
    pulse: Arc<LoopPulse>,
) {
    #[expect(clippy::disallowed_methods, reason = "TXN_SWEEP_INTERVAL is not zero")]
    let mut sweep = tokio::time::interval(ms(TXN_SWEEP_INTERVAL));
    // Coalesce missed ticks: after any owner stall the catch-up must be a single
    // pass, not a burst of back-to-back full-map scans (default `Burst`).
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The first `interval` tick is immediate; skip it so the first sweep runs a
    // full interval after start.
    sweep.tick().await;

    loop {
        let intake = Intake {
            gate: &owner.stream_gate,
            events: &owner.events_tx,
            deferring: !owner.deferred_events.is_empty(),
        };
        let work = tokio::select! {
            biased;
            Some(f) = forget_rx.recv() => Work::Forget(f),
            Some(u) = unreached_rx.recv() => Work::Unreached(u),
            cmd = cmd_rx.recv() => match cmd {
                Some(c) => Work::Command(c),
                None => break, // all handles dropped → shut down
            },
            Some(timer) = next_expired(&mut owner.timers), if !owner.timers.is_empty() => {
                Work::Timer(timer)
            }
            _ = sweep.tick() => Work::Sweep,
            packet = homes.recv(intake) => match packet {
                Some((p, home)) => Work::Packet(p, home),
                None => break, // endpoint closed
            },
        };
        pulse.turning();
        match work {
            Work::Forget(f) => owner.forget_unanswered(&f.key, &f.call_id, &f.from_tag),
            Work::Unreached(u) => owner.end_unreached(u),
            Work::Command(c) => owner.handle_command(&homes, c).await,
            Work::Timer(t) => owner.fire_timer(&homes, t).await,
            Work::Sweep => owner.sweep(),
            Work::Packet(mut p, home) => {
                let place = std::mem::take(&mut p.queued);
                let behind = std::time::Duration::from_millis(p.behind_ms.into());
                let carried = OnStream { connection: p.connection, behind, place };
                owner.on_stream = owner.is_reliable(home).then_some(carried);
                owner.sender = p.peer.take();
                owner.zone = p.zone.take();
                owner.is_told_unreached = p.unreached;
                owner.handle_packet(&homes, p, home).await;
                owner.on_stream = None;
                owner.sender = None;
                owner.zone = None;
                owner.is_told_unreached = false;
            }
        }
        // End-of-turn: emit deferred CallQuiesced notices AFTER this turn's
        // protocol events, so the router never self-releases a takeover copy ahead
        // of the ACK/Timeout that cleared the call's last txn (ADR-0014 ordering).
        owner.flush_owed_sends(&homes).await;
        owner.flush_pending_quiesce();
        // Sample the DelayQueue depth (O(1)) so a timer/slab leak is visible even
        // when active_transactions is flat (the no-chaos RSS-climb localisation).
        owner
            .metrics
            .timer_queue_len
            .store(owner.timers.len(), std::sync::atomic::Ordering::Relaxed);
        owner
            .metrics
            .event_queue_deferred
            .store(owner.deferred_events.len(), std::sync::atomic::Ordering::Relaxed);
        pulse.waiting();
    }
}
