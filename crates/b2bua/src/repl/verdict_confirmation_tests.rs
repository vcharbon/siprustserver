//! A dead verdict meeting the Backup flow's stream down is confirmed by one
//! connect made at once (ADR-0047 D1): it skips the backoff, a connect in
//! flight starts afresh, and it is bounded by its own connect bound. A frame
//! on it speaks for the peer; a refusal or the bound confirms the verdict.
//!
//! ```text
//!   peer takes it           → a frame          → not confirmed, the backoff skipped
//!   open stream cut after the verdict, no frame → the same one connect
//!   peer refuses it         → confirmed at once
//!   peer answers nothing    → confirmed one connect bound after the verdict,
//!                             never at the bound of the connect in flight before it
//!   peer answers 1 ms inside / outside the bound → not confirmed / confirmed
//!   verdict at the instant the backoff ends      → not confirmed, either order
//!   (a stream that ends with no frame confirms it: `failover-harness`'s cells)
//!   multi-thread runtime, real clock             → not confirmed, no backoff waited
//!   a refused asked connect                      → the backoff schedule unchanged
//!   asked while backing off                      → the step starts again from it
//!   the peer restarted: a frame of a new generation → confirmed
//!   the peer restarted and writes: a write of a new generation → not confirmed
//!   a connect taken with no frame                → confirmed at the idle bound
//!   the puller respawned meanwhile               → confirmed
//!   the last frame at the verdict, then silence  → the one connect, never refuted
//!   only Noops past the router-age bound          → confirmed past the silence bound
//!   hearing: a new generation that wrote nothing  → unheard until its first write
//!   hearing: the peer left the set, still speaking → heard, then no flow once confirmed
//!   a freeze shared with the peer after the connect → not confirmed at the thaw
//!   the same freeze as a clock jump, any poll order  → not confirmed
//!   no address found, one kept                   → the connect goes to it: not confirmed
//!   no address found or kept                     → no connect, not confirmed at the bound
//! ```

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use topology::Peer;

use super::scripted_peer::{
    backing_up, backing_up_in, backing_up_resolved, into_a_long_backoff, settle, Answer, Outage,
    PEER,
};
use super::test_support::{fast_config, tick};
use super::{Hearing, PullerConfig, ReplicationSupervisor};

const CONNECT_BOUND: Duration = Duration::from_millis(2_000);

/// Run `confirms_dead` for a verdict taken now, on a task of its own.
fn verdict(sup: &ReplicationSupervisor) -> tokio::task::JoinHandle<bool> {
    let sup = sup.clone();
    let since = Instant::now();
    tokio::spawn(async move { sup.confirms_dead(PEER, since).await })
}

#[tokio::test(start_paused = true)]
async fn a_stream_down_skips_the_backoff_and_a_frame_on_it_refutes_the_verdict() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    into_a_long_backoff(&script).await;
    let at = Instant::now();
    let confirmed = verdict(&sup);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(confirmed.is_finished(), "answered by the one connect, not after the backoff");
    assert!(!confirmed.await.unwrap(), "a frame from the peer: not confirmed");
    assert_eq!(script.last_connect(), at, "the connect was made at the verdict");
}

#[tokio::test(start_paused = true)]
async fn a_refused_connect_confirms_the_verdict_at_once() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    into_a_long_backoff(&script).await;
    script.answer(Answer::Refuse);
    let confirmed = verdict(&sup);
    settle().await;
    assert!(confirmed.is_finished(), "confirmed by the refusal");
    assert!(confirmed.await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_connect_confirms_one_connect_bound_after_the_verdict() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    script.answer(Answer::Silence);
    script.hang_up();
    // The puller's own connect is in flight, 1.5 s into its bound.
    tick(150).await;
    let in_flight = script.last_connect();
    tokio::time::sleep_until(in_flight + Duration::from_millis(1_500)).await;
    let at = Instant::now();
    let confirmed = verdict(&sup);
    tokio::time::sleep_until(in_flight + CONNECT_BOUND + Duration::from_millis(1)).await;
    assert!(!confirmed.is_finished(), "the connect in flight started afresh at the verdict");
    assert_eq!(script.last_connect(), at, "the connect that answers starts at the verdict");
    tokio::time::sleep_until(at + CONNECT_BOUND - Duration::from_millis(1)).await;
    settle().await;
    assert!(!confirmed.is_finished(), "within its bound");
    tokio::time::sleep_until(at + CONNECT_BOUND).await;
    settle().await;
    assert!(confirmed.is_finished(), "at its bound");
    assert!(confirmed.await.unwrap(), "no answer: confirmed");
}

/// The peer answers `after` the verdict, its connect waiting meanwhile.
async fn answered_after(after: Duration) -> bool {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    script.answer(Answer::Silence);
    script.hang_up();
    tick(300).await;
    let at = Instant::now();
    let confirmed = verdict(&sup);
    tokio::time::sleep_until(at + after).await;
    script.answer(Answer::Take);
    tokio::time::sleep(Duration::from_millis(50)).await;
    settle().await;
    assert!(confirmed.is_finished());
    confirmed.await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_peer_answering_just_inside_the_bound_refutes_the_verdict() {
    assert!(!answered_after(CONNECT_BOUND - Duration::from_millis(1)).await);
}

#[tokio::test(start_paused = true)]
async fn a_peer_answering_just_past_the_bound_confirms_the_verdict() {
    assert!(answered_after(CONNECT_BOUND + Duration::from_millis(1)).await);
}

/// The verdict lands at the very instant the puller's first backoff (its
/// floor, 100 ms) ends and its own connect succeeds, read before or after
/// the puller runs: the peer's frame refutes it either way.
async fn verdict_at_the_backoffs_end(puller_first: bool) -> bool {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    let cut = Instant::now();
    script.hang_up();
    tokio::time::sleep_until(cut + Duration::from_millis(100)).await;
    if puller_first {
        settle().await;
    }
    let confirmed = verdict(&sup);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(confirmed.is_finished());
    confirmed.await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_verdict_read_as_the_backoff_ends_is_refuted() {
    assert!(!verdict_at_the_backoffs_end(false).await);
}

#[tokio::test(start_paused = true)]
async fn a_verdict_read_once_the_backoffs_connect_ran_is_refuted() {
    assert!(!verdict_at_the_backoffs_end(true).await);
}

/// On a multi-thread runtime and the real clock, with a backoff floor far
/// above the wait: the verdict's connect is made at once and refutes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_multi_thread_runtime_the_connect_is_made_at_once() {
    let config = PullerConfig {
        backoff_init_ms: 30_000,
        backoff_max_ms: 30_000,
        connect_timeout_ms: 500,
        ..fast_config()
    };
    let (sup, script) = backing_up(config).await;
    let up = Instant::now();
    while !sup.heard_from_since(PEER, up) && up.elapsed() < CONNECT_BOUND {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(sup.heard_from_since(PEER, up), "the Backup flow streams");
    script.hang_up();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let at = Instant::now();
    let confirmed = tokio::time::timeout(Duration::from_millis(900), verdict(&sup)).await;
    let confirmed = confirmed.expect("answered well before the 30 s backoff").unwrap();
    assert!(!confirmed, "a frame from the peer: not confirmed");
    assert!(script.last_connect() >= at, "the connect was made after the verdict");
}

/// The stream is open at the verdict and cut before any frame since: its end
/// leads to the same one connect, which the peer takes (`true`) or refuses.
async fn cut_after_the_verdict(peer_takes: bool) -> bool {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    let confirmed = verdict(&sup);
    settle().await;
    if !peer_takes {
        script.answer(Answer::Refuse);
    }
    script.hang_up();
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(confirmed.is_finished(), "answered by the one connect, not after the backoff");
    confirmed.await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn an_open_stream_cut_after_the_verdict_and_reconnected_refutes_it() {
    assert!(!cut_after_the_verdict(true).await);
}

#[tokio::test(start_paused = true)]
async fn an_open_stream_cut_after_the_verdict_and_refused_confirms_it() {
    assert!(cut_after_the_verdict(false).await);
}

/// The connect a verdict asks for leaves the backoff where it stood: once it
/// is refused, the Backup flow's puller connects again on its own schedule,
/// at the same instant as the Reclaim flow's, which nothing asked.
#[tokio::test(start_paused = true)]
async fn a_refused_connect_asked_for_leaves_the_backoff_schedule_as_it_stood() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    script.answer(Answer::Refuse);
    let cut = Instant::now();
    script.hang_up();
    settle().await;
    let confirmed = verdict(&sup);
    settle().await;
    assert!(confirmed.await.unwrap(), "refused: confirmed");
    tokio::time::sleep_until(cut + Duration::from_millis(150)).await;
    let connects = script.connects.lock().unwrap().clone();
    let at = |t: Instant| connects.iter().filter(|c| **c == t).count();
    assert_eq!(at(cut), 1, "the asked connect, at the verdict");
    assert_eq!(at(cut + Duration::from_millis(100)), 2, "both flows at their first backoff step");
}

/// The peer restarted in place: the one connect reaches its new process,
/// whose frames carry a new generation. The incarnation the verdict named is
/// dead: confirmed.
#[tokio::test(start_paused = true)]
async fn a_frame_of_a_new_generation_confirms_the_verdict() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    into_a_long_backoff(&script).await;
    script.gen.store(2, Ordering::SeqCst);
    let confirmed = verdict(&sup);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(confirmed.is_finished(), "answered by the new process's first frame");
    assert!(confirmed.await.unwrap(), "another incarnation speaks: confirmed");
}

/// The peer restarted in place and already holds its calls: the first frame of
/// its new generation is a write. A copy made now would never meet its reclaim
/// write, and its own reclaim takes its calls back: not confirmed.
#[tokio::test(start_paused = true)]
async fn a_write_of_a_new_generation_refutes_the_verdict() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    into_a_long_backoff(&script).await;
    script.gen.store(2, Ordering::SeqCst);
    script.writes.store(true, Ordering::SeqCst);
    let confirmed = verdict(&sup);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(confirmed.is_finished(), "answered by the new process's first frame");
    assert!(!confirmed.await.unwrap(), "the restarted process holds its calls: not confirmed");
}

/// A write of the generation before the one the flow hears now is no return:
/// the restarted process wrote nothing, and may die without.
#[tokio::test(start_paused = true)]
async fn a_write_of_an_older_generation_is_no_write_of_a_later_one() {
    let (sup, script) = backing_up(fast_config()).await;
    script.writes.store(true, Ordering::SeqCst);
    tick(1_000).await;
    script.writes.store(false, Ordering::SeqCst);
    into_a_long_backoff(&script).await;
    script.gen.store(2, Ordering::SeqCst);
    tick(5_000).await;
    assert_eq!(sup.heard_generation(PEER), Some(2), "the verdict would name the restart");
    assert!(!sup.writes_a_later_generation(PEER, 2), "generation 2 wrote nothing, 1 is older");
    assert!(sup.writes_a_later_generation(PEER, 0), "generation 1 is later than 0");
}

/// The peer's kernel takes the connect, its process sends nothing: the
/// stream opened is left at the idle bound with no frame, which confirms.
#[tokio::test(start_paused = true)]
async fn a_connect_taken_with_no_frame_confirms_at_the_idle_bound() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    into_a_long_backoff(&script).await;
    script.mute.store(true, Ordering::SeqCst);
    let at = Instant::now();
    let confirmed = verdict(&sup);
    tokio::time::sleep_until(at + Duration::from_millis(1_999)).await;
    settle().await;
    assert!(!confirmed.is_finished(), "the stream it opened is still within its idle bound");
    tokio::time::sleep_until(at + Duration::from_millis(2_000)).await;
    settle().await;
    assert!(confirmed.is_finished());
    assert!(confirmed.await.unwrap(), "no frame: confirmed");
}

/// A whole-process freeze shared with the peer, right after the peer took the
/// verdict's connect and before its first frame: only the time this node ran
/// counts toward the new stream's idle bound and the confirmation's wait, so
/// the thaw finds the stream open, the peer's frame arrives on it, and the
/// verdict is refuted.
///
/// Timing axes: the freeze starts at the connect and lasts 5 s, past the idle
/// and connect bounds; this node thaws first, the peer 10 ms later. One bound
/// armed before the freeze, the stream's idle bound, decides.
#[tokio::test(start_paused = true)]
async fn a_freeze_shared_with_the_peer_after_the_connect_refutes_the_verdict() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    into_a_long_backoff(&script).await;
    script.mute.store(true, Ordering::SeqCst);
    let at = Instant::now();
    let confirmed = verdict(&sup);
    settle().await;
    assert_eq!(script.last_connect(), at, "the peer took the verdict's connect");
    let awake = sup.awake();
    awake.hold();
    tokio::time::sleep(Duration::from_secs(5)).await;
    awake.release();
    tokio::time::sleep(Duration::from_millis(10)).await;
    script.mute.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(10)).await;
    settle().await;
    assert!(confirmed.is_finished(), "answered by the peer's first frame");
    assert!(!confirmed.await.unwrap(), "a frame from the peer: not confirmed");
}

/// [`a_freeze_shared_with_the_peer_after_the_connect_refutes_the_verdict`],
/// the freeze made as a real one is: the clock jumps 5 s with no task polled,
/// so the heartbeat's late beat alone tells the gap, and the thaw finds the
/// peer's frame and every overdue bound ready at once. Whichever the thaw
/// polls first, the verdict is refuted; without the running time it is
/// confirmed on some poll orders only.
#[tokio::test(start_paused = true)]
async fn a_freeze_made_by_a_clock_jump_after_the_connect_refutes_the_verdict() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    into_a_long_backoff(&script).await;
    let at = Instant::now();
    let confirmed = verdict(&sup);
    settle().await;
    assert_eq!(script.last_connect(), at, "the verdict's connect was taken");
    tokio::time::advance(Duration::from_secs(5)).await;
    settle().await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(confirmed.is_finished());
    assert!(!confirmed.await.unwrap(), "a shared freeze: the peer's frame refutes it");
}

/// The Backup flow's puller is replaced while the one connect waits (the
/// peer's binding moved): the request is dropped with it, which confirms.
#[tokio::test(start_paused = true)]
async fn a_puller_respawned_mid_wait_confirms_the_verdict() {
    let (sup, script, membership) = backing_up_in(fast_config()).await;
    tick(1_000).await;
    script.answer(Answer::Silence);
    script.hang_up();
    settle().await;
    let confirmed = verdict(&sup);
    tick(200).await;
    assert!(!confirmed.is_finished(), "the connect waits");
    membership.change_address(Peer::new(PEER, "w0-moved"));
    tick(200).await;
    assert!(confirmed.is_finished(), "the request went with the replaced puller");
    assert!(confirmed.await.unwrap());
}

/// A refused connect asked for in the middle of a backoff step: the step
/// starts again from that connect, at the same length.
#[tokio::test(start_paused = true)]
async fn a_connect_asked_for_mid_backoff_restarts_the_step_from_it() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    script.answer(Answer::Refuse);
    let cut = Instant::now();
    script.hang_up();
    // Refused connects at +100 and +300; the step from +300 lasts 400 ms.
    tokio::time::sleep_until(cut + Duration::from_millis(500)).await;
    let asked = Instant::now();
    assert!(verdict(&sup).await.unwrap(), "refused: confirmed");
    tokio::time::sleep_until(cut + Duration::from_millis(1_000)).await;
    let connects = script.connects.lock().unwrap().clone();
    let at = |t: Instant| connects.iter().filter(|c| **c == t).count();
    assert_eq!(at(cut + Duration::from_millis(700)), 1, "the Reclaim flow, on its schedule");
    assert_eq!(at(asked + Duration::from_millis(400)), 1, "the Backup flow, a whole step later");
}

/// The last frame lands at the verdict's instant and the peer goes quiet:
/// the stream's idle end and the silence bound fall on the same instant, and
/// the stream's end wins: the one connect follows, never a refutation.
#[tokio::test(start_paused = true)]
async fn a_silent_stream_ending_at_the_silence_bound_is_never_read_alive() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    let mut before = Instant::now();
    while !sup.heard_from_since(PEER, before) {
        before = Instant::now();
        tokio::time::sleep(Duration::from_millis(1)).await;
        settle().await;
    }
    script.mute.store(true, Ordering::SeqCst);
    script.answer(Answer::Refuse);
    let confirmed = verdict(&sup);
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    assert!(confirmed.await.unwrap(), "silent through the bound, refused: confirmed");
}

/// [`a_silent_stream_ending_at_the_silence_bound_is_never_read_alive`], this
/// node held frozen for 3 s inside the bound: both bounds count the same
/// running time, the stream's idle end still comes first, and the verdict is
/// confirmed once this node ran the bound, never sooner.
#[tokio::test(start_paused = true)]
async fn a_silent_stream_ending_at_the_silence_bound_after_a_freeze_is_never_read_alive() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    let mut before = Instant::now();
    while !sup.heard_from_since(PEER, before) {
        before = Instant::now();
        tokio::time::sleep(Duration::from_millis(1)).await;
        settle().await;
    }
    script.mute.store(true, Ordering::SeqCst);
    script.answer(Answer::Refuse);
    let confirmed = verdict(&sup);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let awake = sup.awake();
    awake.hold();
    tokio::time::sleep(Duration::from_secs(3)).await;
    awake.release();
    tokio::time::sleep(Duration::from_millis(1_400)).await;
    settle().await;
    assert!(!confirmed.is_finished(), "1.9 s of running time: within the bound");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(confirmed.await.unwrap(), "silent through the bound, refused: confirmed");
}

/// The peer's router stopped while its replication server streams on: its
/// `Noop`s state an age past [`ROUTER_AGE_BOUND`], speak for no one, and the
/// open stream confirms the verdict a tick past the silence bound.
#[tokio::test(start_paused = true)]
async fn an_open_stream_of_stale_noops_confirms_the_verdict_past_the_silence_bound() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    script.stuck.store(true, Ordering::SeqCst);
    tick(1_000).await;
    let at = Instant::now();
    let confirmed = verdict(&sup);
    tokio::time::sleep_until(at + sup.silence_bound()).await;
    settle().await;
    assert!(!confirmed.is_finished(), "still within the silence bound");
    tokio::time::sleep_until(at + sup.silence_bound() + Duration::from_millis(2)).await;
    settle().await;
    assert!(confirmed.is_finished(), "answered a tick past the silence bound");
    assert!(confirmed.await.unwrap(), "only stale Noops arrived: confirmed");
    assert_eq!(sup.hearing(PEER), Hearing::Unheard, "stale Noops leave the peer unheard");
}

/// A stuck router's stream reopened by the one connect: its stale `Noop`s
/// confirm the verdict as on a stream open at it.
#[tokio::test(start_paused = true)]
async fn a_reconnect_carrying_stale_noops_confirms_the_verdict() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    into_a_long_backoff(&script).await;
    script.stuck.store(true, Ordering::SeqCst);
    let confirmed = verdict(&sup);
    tokio::time::sleep(sup.silence_bound() + Duration::from_millis(500)).await;
    settle().await;
    assert!(confirmed.is_finished(), "answered within the silence bound of the reconnect");
    assert!(confirmed.await.unwrap(), "only stale Noops arrived: confirmed");
}

/// The peer wrote, then restarted: its new generation's `Noop`s speak for
/// none of the calls its writes carried, so the flow does not hear it until
/// that generation writes.
#[tokio::test(start_paused = true)]
async fn a_restarted_peer_is_not_heard_until_its_new_generation_writes() {
    let (sup, script) = backing_up(fast_config()).await;
    script.writes.store(true, Ordering::SeqCst);
    script.hang_up();
    tick(1_000).await;
    assert_eq!(sup.hearing(PEER), Hearing::Heard, "the writer's own generation: heard");

    script.writes.store(false, Ordering::SeqCst);
    script.gen.store(2, Ordering::SeqCst);
    script.hang_up();
    tick(1_000).await;
    assert_eq!(sup.heard_generation(PEER), Some(2), "the new generation's frames arrive");
    assert_eq!(sup.hearing(PEER), Hearing::Unheard, "a generation that wrote nothing: unheard");

    script.writes.store(true, Ordering::SeqCst);
    script.hang_up();
    tick(1_000).await;
    assert_eq!(sup.hearing(PEER), Hearing::Heard, "its first write: heard");
}

/// A peer that left the membership set is heard as a member is while its
/// departure waits on its stream's confirmation and the stream speaks; once
/// the stream ends and the departure is confirmed, no flow runs.
#[tokio::test(start_paused = true)]
async fn a_peer_leaving_the_set_is_heard_until_its_departure_is_confirmed() {
    let (sup, script, membership) = backing_up_in(fast_config()).await;
    tick(1_000).await;
    assert_eq!(sup.hearing(PEER), Hearing::Heard, "a streaming member: heard");

    membership.remove(PEER);
    tick(500).await;
    assert!(sup.heard_from_since(PEER, Instant::now() - Duration::from_millis(450)));
    assert_eq!(sup.hearing(PEER), Hearing::Heard, "it left the set, its stream speaks: heard");

    script.answer(Answer::Refuse);
    script.hang_up();
    tick(1_000).await;
    assert_eq!(sup.hearing(PEER), Hearing::NoFlow, "the departure confirmed: no flow runs");
}

/// A peer found once, then never: its stream ends and the verdict's connect
/// goes to the address kept, where the peer answers, so it is not confirmed.
#[tokio::test(start_paused = true)]
async fn a_lookup_finding_no_address_connects_to_the_kept_one_and_refutes_the_verdict() {
    let finds = Arc::new(AtomicBool::new(true));
    let (sup, script, _) = backing_up_resolved(fast_config(), Outage(finds.clone())).await;
    tick(1_000).await;
    finds.store(false, Ordering::SeqCst);
    into_a_long_backoff(&script).await;
    let at = Instant::now();
    let confirmed = verdict(&sup);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(confirmed.is_finished(), "answered by the connect to the kept address");
    assert!(!confirmed.await.unwrap(), "a frame from the peer: not confirmed");
    assert_eq!(script.last_connect(), at, "the connect was made at the verdict");
}

/// A peer no lookup ever found: the verdict's attempt waits out the connect
/// bound, connects nowhere, and confirms nothing.
#[tokio::test(start_paused = true)]
async fn no_address_found_or_kept_confirms_nothing_at_the_connect_bound() {
    let finds = Arc::new(AtomicBool::new(false));
    let (sup, script, _) = backing_up_resolved(fast_config(), Outage(finds)).await;
    tick(5_000).await;
    assert_eq!(sup.hearing(PEER), Hearing::Unheard, "past both hard timers the Backup flow runs");
    let at = Instant::now();
    let confirmed = verdict(&sup);
    tokio::time::sleep_until(at + CONNECT_BOUND - Duration::from_millis(1)).await;
    settle().await;
    assert!(!confirmed.is_finished(), "undecided within the connect bound");
    tokio::time::sleep_until(at + CONNECT_BOUND).await;
    settle().await;
    assert!(confirmed.is_finished(), "answered at the connect bound");
    assert!(!confirmed.await.unwrap(), "no address: not confirmed");
    assert!(script.connects.lock().unwrap().is_empty(), "no connect was made");
}
