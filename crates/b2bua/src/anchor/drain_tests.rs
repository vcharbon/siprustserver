//! A drained worker's exit waits, within the drain's bound, for the commands
//! queued for its relay to be sent, its releases among them, as it does for
//! its limiter's releases.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Semaphore;

use crate::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, Open, Probe, RelayCounts,
    Release, SessionReport, Unreachable,
};
use crate::decision::ScriptedDecisionEngine;
use crate::drain::{DrainBounds, DrainExit};
use crate::router::test_relay::{node_on, PAIR};

/// A relay that answers a release only once the test lets one go, keeping
/// the name of each release it answered.
struct Gated {
    go: Semaphore,
    released: Mutex<Vec<String>>,
}

#[async_trait]
impl AnchorPort for Gated {
    fn pair(&self) -> &str {
        PAIR
    }

    async fn open(&self, _: &Open) -> Result<AnchorGrant, AnchorRefused> {
        Err(AnchorRefused("no opening in these tests".to_string()))
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        let AnchorCommand::Release(release) = command else { return Ok(Answer::Taken) };
        let _permit = self.go.acquire().await.unwrap();
        self.released.lock().unwrap().push(release.session.clone());
        Ok(Answer::Released(SessionReport::default()))
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(BTreeSet::new())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        Ok(Probe::default())
    }
}

const BOUNDS: DrainBounds = DrainBounds {
    grace: Duration::from_secs(5),
    floor: Duration::from_secs(1),
    release_flush: Duration::from_secs(3),
    cdr_flush: Duration::ZERO,
};

/// The names of two calls' sessions.
const NAMES: [&str; 2] = ["w0|call-1@192.0.2.10|tag-1#mark1", "w0|call-2@192.0.2.10|tag-2#mark2"];

#[tokio::test(start_paused = true)]
async fn a_worker_drained_with_releases_queued_sends_them_before_it_exits() {
    let relay = Arc::new(Gated { go: Semaphore::new(0), released: Mutex::default() });
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let node = node_on(decision, |_| {}, relay.clone()).await;
    let ctx = node.core.router_ctx().clone();
    let worker_relay = ctx.anchor.as_ref().expect("the worker is given the relay");
    for name in NAMES {
        worker_relay.hand_over(AnchorCommand::Release(Release::new(name)));
    }
    let drain = tokio::spawn(async move { (node.core.drain(BOUNDS).await, node) });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!drain.is_finished(), "a worker with no call waits for its queued releases");
    assert!(relay.released.lock().unwrap().is_empty());

    relay.go.add_permits(NAMES.len());
    let (outcome, node) = drain.await.unwrap();
    assert_eq!(*relay.released.lock().unwrap(), NAMES, "every queued release was sent");
    assert_eq!(outcome.exit, DrainExit::Quiescent);
    assert_eq!(outcome.elapsed, Duration::from_secs(1), "the exit followed the last answer");
    assert_eq!(node.core.relay_counts(), Some(RelayCounts::default()), "nothing given up");
}

#[tokio::test(start_paused = true)]
async fn a_drain_gives_up_the_releases_the_relay_has_not_answered_at_its_flush_bound() {
    let relay = Arc::new(Gated { go: Semaphore::new(0), released: Mutex::default() });
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let node = node_on(decision, |_| {}, relay.clone()).await;
    let ctx = node.core.router_ctx().clone();
    let worker_relay = ctx.anchor.as_ref().expect("the worker is given the relay");
    worker_relay.hand_over(AnchorCommand::Release(Release::new(NAMES[0])));
    let outcome = node.core.drain(BOUNDS).await;
    assert_eq!(outcome.elapsed, BOUNDS.release_flush, "the drain's own bound");
    assert!(relay.released.lock().unwrap().is_empty());
    let counts = node.core.relay_counts().expect("the worker is given the relay");
    assert_eq!(counts.releases_given_up, 1, "given up and counted");
}
