//! A front proxy's dead verdict on another worker (ADR-0050 §3, ADR-0047 D1):
//! the `X-Worker-Dead` notice an out-of-dialog OPTIONS carries. The proxy now
//! routes that worker's traffic here, so this node takes over the calls it
//! backs for it that have work in flight, as the departure sweep does, and
//! releases the limiter keys its ended calls owe, writing none of their CDRs
//! ([`super::departure`]), and those of the calls it removed within the last
//! lease ([`super::buried_release`]).
//!
//! A notice is taken only when it verifies under the cluster key and its
//! number stands above every one taken from the same proxy incarnation on the
//! same worker: no clock is compared, so a proxy whose clock stands apart
//! from this node's is heard all the same. A node with no cluster key trusts
//! none. Each verdict is taken once: a copy of the last one taken (a Timer E
//! repeat, up to Timer F, or a replay of it) is a duplicate, neither checked
//! again nor refused; an older one is refused; a later verdict on the same
//! worker, or another proxy's, sweeps again. What a proxy incarnation told is
//! forgotten once nothing of it was heard for the hold of
//! [`VerdictBounds`](crate::repl::VerdictBounds). Only the first notice of a
//! request is read. A notice naming this node is ignored: a proxy that reads
//! it dead routes its calls to their backups.
//!
//! A taken verdict acts once this node's own Backup flow from that worker
//! confirms it ([`ReplicationSupervisor::confirms_dead`]): an open stream that
//! ends within its silence bound with no frame since the verdict, or, with
//! the stream down or reconnecting, one connect made at once that is refused
//! or runs out its bound. A frame after the verdict, of the incarnation the
//! flow streamed then, speaks for a live worker the proxy misread, and a write
//! of another generation for a restarted one that holds its calls again:
//! nothing is taken over. Another generation's frame that writes nothing
//! confirms it, and its first write then stops the sweep (ADR-0047 D1). One wait
//! runs per worker. A node that pulls no stream acts at once.
//!
//! A worker whose verdict acted reads dead here until a frame from it arrives
//! or this node's Backup puller from it is spawned anew, at its return to the
//! set or at a new binding of its endpoint ([`primary_read_dead`]); either
//! clears the verdict. A call a copy here ends meanwhile releases its limiter key at its
//! end, and its CDR waits for the worker's departure or reconcile, or, while
//! the worker reads not ready, for the replica's TTL reap (ADR-0047 D8).
//!
//! A message a proxy routes here for a call of a worker this node does not
//! hear is a verdict too, told by its routing ([`confirm_routed`]): it shares
//! the one wait per worker, and acts as a notice does once confirmed. The
//! message waits with it, held off its call's queue, up to the `held_max` of
//! [`VerdictBounds`](crate::repl::VerdictBounds) per worker: once confirmed it is taken in again, and the worker read dead
//! serves it here; refuted, it gets what it was held with ([`Refuted`]): it is
//! left to the worker ([`super::one_owner::leave`]), or dropped as another
//! worker's initial INVITE copy ([`super::foreign_copy`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use sip_ids::SigningKey;
use sip_message::dead_notice::{dead_notice, DeadNotice, ReceivedNotice};
use sip_message::{SipMessage, SipRequest};

use b2bua_sdk::event::CallEvent;

use super::commit::Steps;
use super::departure::{keeps_calls_of, take_over_read_dead};
use super::RouterCtx;
use crate::poison::{locked, DEAD_VERDICTS};
use crate::repl::ReplicationSupervisor;
use crate::turn_probe::SharedStep;

/// The last notice taken from one proxy incarnation on one worker.
#[derive(Clone, Copy)]
struct Taken {
    seq: u64,
    /// When a notice of the incarnation on the worker was last heard.
    heard: Instant,
}

/// How a notice stands against those taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    /// Above every one taken from its incarnation on its worker, or the first.
    New,
    /// The last one taken, again.
    Repeat,
    /// Below the last one taken.
    Older,
}

/// The verdicts this node took, by the proxy incarnation that told them and
/// the worker they name, each kept while heard within the hold of
/// [`VerdictBounds`](crate::repl::VerdictBounds).
#[derive(Default)]
pub(crate) struct VerdictBook {
    taken: Mutex<HashMap<(u64, String), Taken>>,
    /// The workers whose verdict waits on the Backup flow's confirmation: one
    /// wait per worker, however many verdicts on it arrive meanwhile.
    pending: Mutex<HashMap<String, Pending>>,
    /// The workers whose verdict acted, each with its latest.
    acted: Mutex<HashMap<String, Acted>>,
    /// The foreign INVITE copies taken in again ([`take_in_again`]), by
    /// Call-ID and top Via branch, each with when it was first received here,
    /// until the router takes it in ([`reentered_receipt`]).
    receipts: Mutex<HashMap<(String, String), Instant>>,
}

/// A verdict that acted: the instant it did, the incarnation it named, and the
/// run of this node's Backup puller from the worker it was confirmed on
/// ([`ReplicationSupervisor::backup_run`]).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Acted {
    at: Instant,
    generation: Option<u64>,
    run: Option<u64>,
}

impl VerdictBook {
    /// How `notice` stands at `now`, forgetting first every incarnation's
    /// notices on a worker not heard within `hold`; a repeat is heard anew.
    fn standing(&self, notice: &DeadNotice, now: Instant, hold: Duration) -> Standing {
        let mut taken = locked(&self.taken, DEAD_VERDICTS);
        taken.retain(|_, last| now.saturating_duration_since(last.heard) <= hold);
        match taken.get_mut(&(notice.proxy, notice.ordinal.clone())) {
            None => Standing::New,
            Some(last) if notice.seq > last.seq => Standing::New,
            Some(last) if notice.seq == last.seq => {
                last.heard = now;
                Standing::Repeat
            }
            Some(_) => Standing::Older,
        }
    }

    /// Mark a confirmation pending for `ordinal`, told as `told`, holding
    /// `routed`, the message that told it and the most held, while fewer are;
    /// whether none was pending, and whether `routed` is held.
    fn start_pending(
        &self,
        ordinal: &str,
        told: Told,
        routed: Option<(Routed, usize)>,
    ) -> (bool, bool) {
        let mut pending = locked(&self.pending, DEAD_VERDICTS);
        let started = !pending.contains_key(ordinal);
        let entry = pending.entry(ordinal.to_string()).or_default();
        entry.noticed |= matches!(told, Told::Notice { .. });
        entry.doubted |= !matches!(told, Told::Routed { heard: true });
        let held = match routed {
            Some((routed, most)) if entry.held.len() < most => {
                entry.held.push(routed);
                true
            }
            _ => false,
        };
        (started, held)
    }

    /// Whether a confirmation is pending for `ordinal` that something other
    /// than a message for a worker heard then told.
    fn is_doubted(&self, ordinal: &str) -> bool {
        locked(&self.pending, DEAD_VERDICTS).get(ordinal).is_some_and(|pending| pending.doubted)
    }

    /// The confirmation pending for `ordinal` ended: what it stood for.
    fn end_pending(&self, ordinal: &str) -> Pending {
        locked(&self.pending, DEAD_VERDICTS).remove(ordinal).unwrap_or_default()
    }

    /// Keep `received`, when the foreign INVITE copy `event` was first
    /// received here, while it is taken in again.
    fn note_receipt(&self, event: &CallEvent, received: Instant) {
        if let Some(key) = receipt_key(event) {
            locked(&self.receipts, DEAD_VERDICTS).insert(key, received);
        }
    }

    /// Take `notice`, heard at `now`; whether it stood above every one taken
    /// from its incarnation on its worker.
    fn take(&self, notice: &DeadNotice, now: Instant) -> bool {
        let mut taken = locked(&self.taken, DEAD_VERDICTS);
        let key = (notice.proxy, notice.ordinal.clone());
        match taken.get(&key) {
            Some(last) if last.seq >= notice.seq => false,
            _ => {
                taken.insert(key, Taken { seq: notice.seq, heard: now });
                true
            }
        }
    }

    /// A verdict on `ordinal`, naming the incarnation `generation`, acted now,
    /// confirmed on the Backup puller run `run`.
    fn acted(&self, ordinal: &str, generation: Option<u64>, run: Option<u64>) {
        let verdict = Acted { at: Instant::now(), generation, run };
        locked(&self.acted, DEAD_VERDICTS).insert(ordinal.to_string(), verdict);
    }

    /// The latest verdict on `ordinal` that acted, if one did.
    fn acted_on(&self, ordinal: &str) -> Option<Acted> {
        locked(&self.acted, DEAD_VERDICTS).get(ordinal).copied()
    }

    /// Whether a verdict on some worker acted and is not forgotten yet: no
    /// worker reads dead here otherwise ([`peer_read_dead`]).
    pub(super) fn any_acted(&self) -> bool {
        !locked(&self.acted, DEAD_VERDICTS).is_empty()
    }

    /// Forget `verdict` on `ordinal`; a later one stays.
    fn forget(&self, ordinal: &str, verdict: Acted) {
        let mut acted = locked(&self.acted, DEAD_VERDICTS);
        if acted.get(ordinal) == Some(&verdict) {
            acted.remove(ordinal);
        }
    }
}

/// What one pending confirmation stands for.
#[derive(Default)]
struct Pending {
    /// A notice is among the verdicts it stands for.
    noticed: bool,
    /// So is a verdict told by more than a message for a worker heard then.
    doubted: bool,
    /// The routed messages that wait on it, in arrival order.
    held: Vec<Routed>,
}

/// A message a proxy routed here for a worker this node does not hear, held
/// while that worker's death is confirmed.
pub(super) struct Routed {
    pub(super) event: CallEvent,
    pub(super) refuted: Refuted,
}

/// What a held message gets once its worker's death is refuted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refuted {
    /// Left to the worker ([`super::one_owner::leave`]).
    Left,
    /// Dropped: another worker's initial INVITE copy, first received here at
    /// `received` ([`super::foreign_copy::drop_copy`]). Taken in again once
    /// confirmed, it is judged from `received` ([`reentered_receipt`]).
    DroppedAsForeign { received: Instant },
}

/// Send the foreign INVITE copy `event`, first received here at `received`,
/// back to the router, which takes it in again judged from `received`.
pub(super) fn take_in_again(ctx: &RouterCtx, event: CallEvent, received: Instant) {
    ctx.dead_verdicts.note_receipt(&event, received);
    let _ = ctx.reentry_tx.send(event);
}

/// When the foreign INVITE copy `event`, taken in again once its worker's
/// death was confirmed or its wait for that worker ended, was first received
/// here; forgotten once read.
pub(super) fn reentered_receipt(ctx: &RouterCtx, event: &CallEvent) -> Option<Instant> {
    let key = receipt_key(event)?;
    locked(&ctx.dead_verdicts.receipts, DEAD_VERDICTS).remove(&key)
}

/// The Call-ID and top Via branch of the request `event` carries.
fn receipt_key(event: &CallEvent) -> Option<(String, String)> {
    let CallEvent::Sip { message, .. } = event else { return None };
    let SipMessage::Request(req) = message.as_ref() else { return None };
    let branch = req.top_via().branch()?.to_string();
    Some((req.call_id().as_str().to_string(), branch))
}

/// Whether `call_ref`'s primary is another worker a verdict here acted on,
/// this node's Backup puller from it still the run the verdict was confirmed
/// on, and it has not spoken since, as a confirmation reads it
/// ([`ReplicationSupervisor::speaks_since`]): a frame of the incarnation the
/// verdict named, or a write of another. Such a frame clears the verdict, and
/// so does another run of the puller: the worker left the set and came back,
/// or its endpoint is bound anew, and the new run has read nothing of the
/// process that now holds the ordinal.
pub(super) fn primary_read_dead(ctx: &RouterCtx, call_ref: &str) -> bool {
    call::call_ref_primary(call_ref).is_some_and(|primary| peer_read_dead(ctx, primary))
}

/// Whether the worker `primary` reads dead here, as [`primary_read_dead`]
/// reads a call's primary.
pub(super) fn peer_read_dead(ctx: &RouterCtx, primary: &str) -> bool {
    if primary == ctx.config.self_ordinal {
        return false;
    }
    let Some(verdict) = ctx.dead_verdicts.acted_on(primary) else { return false };
    let cleared = ctx.peer_streams.as_ref().is_some_and(|s| {
        s.backup_run(primary) != verdict.run
            || s.speaks_since(primary, verdict.at, verdict.generation)
    });
    if cleared {
        ctx.dead_verdicts.forget(primary, verdict);
    }
    !cleared
}

/// Whether the Backup flow from the worker `primary`, read dead here by a
/// verdict, last heard another incarnation than the one the verdict named:
/// `primary` restarted and has written nothing yet, its first write clearing
/// the verdict ([`peer_read_dead`]).
pub(super) fn is_back_as_another(ctx: &RouterCtx, primary: &str) -> bool {
    let named = ctx.dead_verdicts.acted_on(primary).and_then(|verdict| verdict.generation);
    let heard = ctx.peer_streams.as_ref().and_then(|s| s.heard_generation(primary));
    named.zip(heard).is_some_and(|(named, heard)| named != heard)
}

/// Why a notice is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    NoKey,
    Unsigned,
    BadSignature,
    /// Below the last notice taken from its incarnation on its worker.
    Older,
}

/// Take the dead notice `req` carries, if any.
pub(super) fn on_options(ctx: &Arc<RouterCtx>, req: &SipRequest) {
    if let Some(received) = dead_notice(req) {
        take(ctx, &received);
    }
}

fn take(ctx: &Arc<RouterCtx>, received: &ReceivedNotice) {
    let now = Instant::now();
    let notice = &received.notice;
    let hold = Duration::from_millis(u64::try_from(ctx.verdict_bounds.hold_ms).unwrap_or(0));
    let standing = ctx.dead_verdicts.standing(notice, now, hold);
    if standing == Standing::Repeat {
        return;
    }
    let checked = verify(ctx.config.cluster_key.as_ref(), received).and_then(|()| {
        if standing == Standing::Older {
            Err(Refusal::Older)
        } else {
            Ok(())
        }
    });
    if let Err(refusal) = checked {
        ctx.metrics.bump_dead_notice_refused();
        tracing::debug!(
            node = observe::node(),
            worker = %notice.ordinal,
            proxy = notice.proxy,
            seq = notice.seq,
            ?refusal,
            "dead notice refused"
        );
        return;
    }
    if notice.ordinal == ctx.config.self_ordinal {
        tracing::info!(node = observe::node(), "a proxy reads this node dead");
        return;
    }
    if !ctx.dead_verdicts.take(notice, now) || !keeps_calls_of(ctx, &notice.ordinal) {
        return;
    }
    ctx.metrics.bump_dead_verdict_taken();
    match &ctx.peer_streams {
        Some(streams) => {
            let told = Told::Notice { seq: notice.seq };
            if ctx.dead_verdicts.start_pending(&notice.ordinal, told, None).0 {
                confirm(ctx, streams.clone(), notice.ordinal.clone(), told);
            }
        }
        None => act(ctx, &notice.ordinal, Told::Notice { seq: notice.seq }, None, None),
    }
}

/// What tells a verdict on a worker.
#[derive(Clone, Copy)]
enum Told {
    /// A proxy's dead notice, of number `seq`.
    Notice { seq: u64 },
    /// A message a proxy routed here for one of the worker's calls, which this
    /// node heard then, or not.
    Routed { heard: bool },
}

impl Told {
    /// The number of the notice that told it.
    fn seq(self) -> Option<u64> {
        match self {
            Self::Notice { seq } => Some(seq),
            Self::Routed { .. } => None,
        }
    }
}

/// Read `ordinal` dead and take over the calls this node backs for it with
/// work in flight. `generation` is the incarnation the verdict named, the one
/// the Backup flow from it last heard before the verdict, `run` the run of
/// that flow's puller then.
fn act(ctx: &Arc<RouterCtx>, ordinal: &str, told: Told, generation: Option<u64>, run: Option<u64>) {
    ctx.dead_verdicts.acted(ordinal, generation, run);
    if !take_over_read_dead(ctx, ordinal, generation) {
        return;
    }
    tracing::info!(
        node = observe::node(),
        worker = %ordinal,
        seq = ?told.seq(),
        "a proxy reads the worker dead and its replication stream confirms it: its in-flight calls are taken over"
    );
}

/// Ask the Backup flow from `ordinal` to confirm it dead, as a notice's
/// verdict is, for `routed`, a message a proxy routed here for one of its
/// calls while this node does not hear it, held until the confirmation ends;
/// the wait pending for it, if any, stands for this one. Whether `routed` is
/// held: `false` past the most held, or on a node that pulls no stream.
/// `heard` is whether this node hears `ordinal` now.
pub(super) fn confirm_routed(
    ctx: &Arc<RouterCtx>,
    (ordinal, heard): (&str, bool),
    routed: Routed,
) -> bool {
    let Some(streams) = &ctx.peer_streams else { return false };
    let told = Told::Routed { heard };
    let routed = (routed, ctx.verdict_bounds.held_max);
    let (started, held) = ctx.dead_verdicts.start_pending(ordinal, told, Some(routed));
    if started {
        confirm(ctx, streams.clone(), ordinal.to_string(), told);
    }
    held
}

/// Whether a confirmation of `ordinal`'s death is pending here. One asked only
/// for messages that came on connections while `ordinal` was heard is none: a
/// datagram is relayed to it meanwhile.
pub(super) fn confirming(ctx: &RouterCtx, ordinal: &str) -> bool {
    ctx.dead_verdicts.is_doubted(ordinal)
}

/// Act on the verdict on `ordinal` once the Backup flow from it confirms it,
/// read from now; a frame from it after now makes the verdict a misread.
fn confirm(ctx: &Arc<RouterCtx>, streams: ReplicationSupervisor, ordinal: String, told: Told) {
    let task_ctx = ctx.clone();
    let since = Instant::now();
    let run = streams.backup_run(&ordinal);
    let confirm: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> = Box::pin(
        async move {
            let (generation, confirmed) = match told {
                Told::Notice { .. } => (
                    streams.heard_generation(&ordinal),
                    streams.confirms_dead(&ordinal, since).await,
                ),
                Told::Routed { .. } => (
                    streams.written_generation(&ordinal),
                    streams.confirms_writer_dead(&ordinal, since).await,
                ),
            };
            let Pending { noticed, held, .. } = task_ctx.dead_verdicts.end_pending(&ordinal);
            if confirmed {
                act(&task_ctx, &ordinal, told, generation, run);
                for Routed { event, refuted } in held {
                    match refuted {
                        Refuted::DroppedAsForeign { received } => {
                            take_in_again(&task_ctx, event, received);
                        }
                        Refuted::Left => {
                            let _ = task_ctx.reentry_tx.send(event);
                        }
                    }
                }
                return;
            }
            let_go_refuted(&task_ctx, &ordinal, &held).await;
            if !noticed {
                tracing::debug!(
                    node = observe::node(),
                    worker = %ordinal,
                    "a message routed here for the worker's call while it speaks on its replication stream: nothing is taken over"
                );
                return;
            }
            task_ctx.metrics.bump_dead_verdict_unconfirmed();
            tracing::info!(
                node = observe::node(),
                worker = %ordinal,
                seq = ?told.seq(),
                "a proxy reads the worker dead while it speaks on its replication stream: nothing is taken over"
            );
        },
    );
    let task = observe::spawn_keeping_node(confirm);
    ctx.dispatcher.track(task.abort_handle());
}

/// Give each message `held` on the confirmation of `ordinal`'s death what it
/// was held with, the confirmation refuted. One whose handling panics is lost
/// alone, and counted.
async fn let_go_refuted(ctx: &RouterCtx, ordinal: &str, held: &[Routed]) {
    for Routed { event, refuted } in held {
        let letting_go = async {
            ctx.turn_probe.shared_step(&ctx.config.self_ordinal, SharedStep::Refuted(event));
            match refuted {
                Refuted::Left => super::one_owner::leave(ctx, event, ordinal).await,
                Refuted::DroppedAsForeign { .. } => {
                    super::foreign_copy::drop_copy(ctx, event).await;
                }
            }
        };
        if !Steps::default().run(letting_go).await {
            ctx.metrics.bump_handler_panic();
            tracing::error!(
                node = observe::node(),
                worker = %ordinal,
                "letting go of a message held on a refuted verdict panicked: it is lost alone"
            );
        }
    }
}

/// Whether `received` verifies under `key`.
fn verify(key: Option<&SigningKey>, received: &ReceivedNotice) -> Result<(), Refusal> {
    let key = key.ok_or(Refusal::NoKey)?;
    let signature = received.signature.as_deref().ok_or(Refusal::Unsigned)?;
    let fields = received.notice.signed_fields();
    if !key.verify(&fields.each_ref().map(Vec::as_slice), signature) {
        return Err(Refusal::BadSignature);
    }
    Ok(())
}

#[cfg(test)]
mod panicked_tests;
#[cfg(test)]
mod tests;
