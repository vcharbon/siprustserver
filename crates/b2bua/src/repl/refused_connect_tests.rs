//! A peer's process is read gone by the refusal of a connect begun since an
//! instant ([`ReplicationSupervisor::until_refused_since`]), which asks for one
//! without hurrying it.
//!
//! ```text
//!   refused since                         → at once
//!   refused before only, since then silent, cut, failed here, taken → never
//!   refused, then a connect ended otherwise                         → no more
//!   a connect in flight begun before      → not counted, left to end; the next is
//!   300 asking during one connect         → that one ends, one more serves all
//!   300 asking over 3 s of refusals       → one connect per backoff floor at most
//!   300 asking, no answer                 → one connect at a time, each its whole bound
//!   a wanted connect refused              → the backoff schedule unchanged
//!   the address kept refuses, no lookup   → never; a lookup finding it → at once
//! ```

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::scripted_peer::{
    backing_up, backing_up_resolved, into_a_long_backoff, settle, Answer, Outage, Script, PEER,
};
use super::test_support::{fast_config, tick};
use super::{PullerConfig, ReplicationSupervisor};

/// How many copies a burst makes wait.
const BURST: usize = 300;

/// The shortest backoff between two connects.
fn floor() -> Duration {
    Duration::from_millis(fast_config().backoff_init_ms)
}

/// Wait for a refusal from now on, on a task of its own.
fn gone(sup: &ReplicationSupervisor) -> JoinHandle<()> {
    let (sup, since) = (sup.clone(), Instant::now());
    tokio::spawn(async move { sup.until_refused_since(PEER, since).await })
}

/// The instants of the connects begun at `since` or after.
fn connects_since(script: &Script, since: Instant) -> Vec<Instant> {
    script.connects.lock().unwrap().iter().copied().filter(|at| *at >= since).collect()
}

/// Both flows down and backing off, the last connect refused.
async fn down(config: PullerConfig) -> (ReplicationSupervisor, Arc<Script>) {
    let (sup, script) = backing_up(config).await;
    tick(1_000).await;
    into_a_long_backoff(&script).await;
    (sup, script)
}

#[tokio::test(start_paused = true)]
async fn a_refusal_of_a_connect_begun_since_reads_the_process_gone_at_once() {
    let (sup, script) = down(fast_config()).await;
    script.answer(Answer::Refuse);
    let since = Instant::now();
    assert!(!sup.refused_since(PEER, since), "the refusals before tell nothing of now");
    let gone = gone(&sup);
    settle().await;
    assert!(gone.is_finished(), "the backoff is skipped");
    assert!(sup.refused_since(PEER, since));
    assert_eq!(connects_since(&script, since).len(), 1);
}

/// Each connect was refused until `since`; from then on they end as `answer`.
async fn refused_before_only(answer: Answer) {
    let (sup, script) = down(fast_config()).await;
    script.answer(answer);
    let since = Instant::now();
    let gone = gone(&sup);
    tick(10_000).await;
    assert!(!connects_since(&script, since).is_empty(), "{answer:?}: a connect was made");
    assert!(!gone.is_finished(), "{answer:?} is no refusal");
    assert!(!sup.refused_since(PEER, since - Duration::from_secs(60)), "{answer:?}: forgotten");
}

#[tokio::test(start_paused = true)]
async fn a_connect_that_is_not_refused_never_reads_the_process_gone() {
    for answer in [Answer::Silence, Answer::Cut, Answer::FailHere, Answer::Take] {
        refused_before_only(answer).await;
    }
}

/// A connect in flight, begun before the ask: it is left to end, its refusal
/// is not counted, and the next, a backoff floor behind its start at the
/// earliest, is.
#[tokio::test(start_paused = true)]
async fn a_connect_begun_before_the_ask_is_left_to_end_and_not_counted() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    script.answer(Answer::Silence);
    script.hang_up();
    tick(150).await;
    let in_flight = script.last_connect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let since = Instant::now();
    let waiting: Vec<_> = (0..BURST).map(|_| gone(&sup)).collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(script.last_connect(), in_flight, "the burst starts no connect afresh");
    assert!(waiting.iter().all(|w| !w.is_finished()));
    script.answer(Answer::Refuse);
    settle().await;
    assert!(waiting.iter().all(JoinHandle::is_finished), "the next connect serves them all");
    let asked = connects_since(&script, since);
    assert_eq!(asked.len(), 1, "the one that serves them, the Reclaim flow still backing off");
}

/// A copy every 10 ms for 3 s, each connect refused: each waits a backoff
/// floor at most, and the connects never come closer than that.
#[tokio::test(start_paused = true)]
async fn a_burst_shares_one_connect_per_backoff_floor() {
    let (sup, script) = down(fast_config()).await;
    script.answer(Answer::Refuse);
    let since = Instant::now();
    let mut waiting = Vec::new();
    for _ in 0..BURST {
        let (sup, asked) = (sup.clone(), Instant::now());
        waiting.push(tokio::spawn(async move {
            sup.until_refused_since(PEER, asked).await;
            asked.elapsed()
        }));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(floor()).await;
    let connects = connects_since(&script, since).len();
    for wait in waiting {
        assert!(wait.is_finished(), "each is served");
        assert!(wait.await.unwrap() <= floor() + Duration::from_millis(1));
    }
    let paced = (since.elapsed().as_millis() / floor().as_millis()) as usize + 1;
    assert!((paced / 2..=paced + 4).contains(&connects), "{connects} connects, {paced} floors");
}

/// A burst against an address that answers nothing: one connect at a time,
/// each given its whole bound.
#[tokio::test(start_paused = true)]
async fn a_burst_against_silence_makes_one_connect_at_a_time() {
    let config = fast_config();
    let (sup, script) = down(config).await;
    script.answer(Answer::Silence);
    let since = Instant::now();
    let mut waiting = Vec::new();
    for _ in 0..BURST {
        waiting.push(gone(&sup));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let bound = Duration::from_millis(config.connect_timeout_ms);
    let connects = connects_since(&script, since).len();
    let most = 2 * (since.elapsed().as_millis() / bound.as_millis() + 1) as usize;
    assert!(connects <= most, "{connects} connects of the two flows in {:?}", since.elapsed());
    assert!(waiting.iter().all(|w| !w.is_finished()), "silence is no refusal");
}

/// A wanted connect, refused, leaves the backoff where it stood: the Backup
/// flow's own connects fall with the Reclaim flow's, which nothing asked.
#[tokio::test(start_paused = true)]
async fn a_wanted_connect_leaves_the_backoff_step_as_it_stood() {
    let (sup, script) = backing_up(fast_config()).await;
    tick(1_000).await;
    script.answer(Answer::Refuse);
    let cut = Instant::now();
    script.hang_up();
    settle().await;
    let asked = gone(&sup);
    settle().await;
    assert!(asked.is_finished());
    tokio::time::sleep_until(cut + Duration::from_millis(150)).await;
    let connects = connects_since(&script, cut);
    assert_eq!(connects.iter().filter(|at| **at == cut + floor()).count(), 2, "{connects:?}");
}

/// The address kept refuses while no lookup names the peer: the peer may have
/// moved, so nothing is read of it. A lookup that finds it there again, and
/// its refusal counts.
#[tokio::test(start_paused = true)]
async fn a_refusal_at_an_address_no_lookup_gave_reads_nothing() {
    let finds = Arc::new(AtomicBool::new(true));
    let (sup, script, _) = backing_up_resolved(fast_config(), Outage(finds.clone())).await;
    tick(1_000).await;
    finds.store(false, Ordering::SeqCst);
    into_a_long_backoff(&script).await;
    script.answer(Answer::Refuse);
    let since = Instant::now();
    let asked = gone(&sup);
    tick(10_000).await;
    assert!(!connects_since(&script, since).is_empty(), "the address kept was tried");
    assert!(!asked.is_finished(), "a stale address");
    finds.store(true, Ordering::SeqCst);
    tick(10_000).await;
    assert!(asked.is_finished(), "the address looked up");
}

/// A peer this node runs no Backup flow from reads neither way.
#[tokio::test(start_paused = true)]
async fn a_peer_no_flow_runs_from_is_never_read_gone() {
    let (sup, _script) = backing_up(fast_config()).await;
    let asked = tokio::spawn(async move { sup.until_refused_since("w9", Instant::now()).await });
    tick(10_000).await;
    assert!(!asked.is_finished());
}
