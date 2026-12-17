//! How [`Awake`] counts a node's running time.
//!
//! ```text
//!   no heartbeat                       → the wall time
//!   a heartbeat beating                → the wall time
//!   a late beat                        → the gap past one beat does not count
//!   held, then released                → the time held does not count
//!   a gap still open                   → no excuse for a read; a bound waits one beat
//!   a heartbeat gone                   → a bound reads the wall time
//! ```

use std::time::Duration;

use tokio::time::Instant;

use super::{Awake, BEAT, GAP_SLACK};

const SECOND: Duration = Duration::from_secs(1);

#[tokio::test(start_paused = true)]
async fn with_no_heartbeat_the_running_time_is_the_wall_time() {
    let awake = Awake::default();
    let from = Instant::now();
    tokio::time::sleep(5 * SECOND).await;
    assert_eq!(awake.ran_since(from), 5 * SECOND);
}

#[tokio::test(start_paused = true)]
async fn a_beating_heartbeat_counts_every_instant() {
    let awake = Awake::default();
    awake.start();
    let from = Instant::now();
    tokio::time::sleep(5 * SECOND).await;
    assert_eq!(awake.ran_since(from), 5 * SECOND);
}

#[tokio::test(start_paused = true)]
async fn a_late_beat_takes_the_gap_past_one_beat_out() {
    let awake = Awake::default();
    awake.start();
    tokio::time::sleep(SECOND).await;
    let from = Instant::now();
    let gap = 3 * SECOND;
    awake.0.send_modify(|r| r.beat(Instant::now()));
    tokio::time::advance(gap).await;
    awake.0.send_modify(|r| r.beat(Instant::now()));
    assert_eq!(awake.ran_since(from), BEAT, "one beat of the gap counts");
}

#[tokio::test(start_paused = true)]
async fn the_time_held_does_not_count() {
    let awake = Awake::default();
    awake.start();
    let from = Instant::now();
    tokio::time::sleep(SECOND).await;
    awake.hold();
    tokio::time::sleep(4 * SECOND).await;
    assert_eq!(awake.ran_since(from), SECOND, "while held");
    awake.release();
    tokio::time::sleep(SECOND).await;
    assert_eq!(awake.ran_since(from), 2 * SECOND, "once released");
}

#[tokio::test(start_paused = true)]
async fn a_bound_counts_running_time_only() {
    let awake = Awake::default();
    awake.start();
    let from = Instant::now();
    let bound = awake.clone();
    let ran = tokio::spawn(async move { bound.ran_for(from, 2 * SECOND).await });
    tokio::time::sleep(SECOND).await;
    awake.hold();
    tokio::time::sleep(5 * SECOND).await;
    assert!(!ran.is_finished(), "held past the wall bound");
    awake.release();
    tokio::time::sleep(SECOND - Duration::from_millis(1)).await;
    assert!(!ran.is_finished(), "1 ms of running time short");
    tokio::time::sleep(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert!(ran.is_finished(), "at the bound of running time");
}

#[tokio::test(start_paused = true)]
async fn an_open_gap_is_no_excuse_for_a_read() {
    let awake = Awake::default();
    awake.0.send_modify(|r| r.last_beat = Some(Instant::now()));
    let from = Instant::now();
    tokio::time::sleep(3 * SECOND).await;
    assert_eq!(awake.ran_since(from), 3 * SECOND, "the heartbeat has not beaten since");
}

#[tokio::test(start_paused = true)]
async fn a_bound_ending_in_an_open_gap_waits_for_the_beat_that_closes_it() {
    let awake = Awake::default();
    awake.start();
    tokio::time::sleep(SECOND).await;
    let from = Instant::now();
    let bound = awake.clone();
    let ran = tokio::spawn(async move { bound.ran_for(from, 2 * SECOND).await });
    tokio::task::yield_now().await;
    tokio::time::advance(5 * SECOND).await;
    tokio::task::yield_now().await;
    tokio::time::sleep(BEAT + GAP_SLACK).await;
    assert!(!ran.is_finished(), "the beat closed the gap: the bound runs on");
    assert!(awake.ran_since(from) < 2 * SECOND);
}

#[tokio::test(start_paused = true)]
async fn with_its_heartbeat_gone_a_bound_reads_the_wall_time() {
    let awake = Awake::default();
    awake.0.send_modify(|r| r.last_beat = Some(Instant::now()));
    let from = Instant::now();
    let bound = awake.clone();
    let ran = tokio::spawn(async move { bound.ran_for(from, 2 * SECOND).await });
    tokio::time::sleep(2 * SECOND + BEAT + GAP_SLACK).await;
    tokio::task::yield_now().await;
    assert!(ran.is_finished(), "one beat past the wall bound");
}
