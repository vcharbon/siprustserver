//! **A primary times each held message's wait for its backup's applied report,
//! per backup** (`b2bua_repl_round_trip_seconds{peer}`, ADR-0055 §3): the
//! span the sync cap bounds, from the message's enqueue right after its write
//! is logged to the report that the backup applied that write. A message
//! released at the cap observes the cap. Under the `off` level no message
//! waits, and none is observed.
//!
//! ```text
//!   replication delayed 20 ms each way   the held ACK observes the 40 ms round trip
//!   replication stalled                  the held ACK observes the cap
//!   sync off, delayed 20 ms each way     nothing observed
//! ```

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::{CallDecisionEngine, ScriptedDecisionEngine};
use b2bua::limiter::NoopLimiter;
use b2bua::repl::SyncLevel;
use failover_harness::{
    assert_call_fully_released, total_cdrs_for, worker_ordinals, FailoverHarness,
    ReplicatedB2buaSut,
};
use scenario_harness::{Agent, Dialog};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const PROXY: &str = "127.0.0.1:5080";
const B1: &str = "127.0.0.1:5091";
const B2: &str = "127.0.0.1:5092";

/// The default sync cap.
const CAP: Duration = Duration::from_millis(100);
/// The replication delay each way.
const DELAY_MS: u64 = 20;
const FAMILY: &str = "b2bua_repl_round_trip_seconds";

struct Cluster {
    fh: FailoverHarness,
    alice: Agent,
    bob: Agent,
    proxy: failover_harness::ProxySut,
    w_b1: ReplicatedB2buaSut,
    w_b2: ReplicatedB2buaSut,
}

impl Cluster {
    fn node(&self, ordinal: &str) -> &ReplicatedB2buaSut {
        if ordinal == "b1" {
            &self.w_b1
        } else {
            &self.w_b2
        }
    }
}

async fn cluster(name: &str, level: SyncLevel) -> Cluster {
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]).with_sync_level(level);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let proxy =
        fh.spawn_proxy(PROXY, &[("b1", B1.parse().unwrap()), ("b2", B2.parse().unwrap())]).await;
    let decision = || -> Arc<dyn CallDecisionEngine> {
        Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070))
    };
    let (rt, ob) = (("127.0.0.1", 5070), ("127.0.0.1", 5080));
    let noop = || Arc::new(NoopLimiter);
    let w_b1 = fh.spawn_worker_limited("b1", "b1", B1, &["b2"], rt, ob, decision(), noop()).await;
    let w_b2 = fh.spawn_worker_limited("b2", "b2", B2, &["b1"], rt, ob, decision(), noop()).await;
    fh.advance(Duration::from_millis(500)).await;
    assert!(w_b1.is_ready() && w_b2.is_ready(), "both workers ready at steady state");
    Cluster { fh, alice, bob, proxy, w_b1, w_b2 }
}

/// What a node's exposition holds of the family under one `peer`: each
/// bucket's count by its `le`, the sum and the count; zeros for no series.
#[derive(Debug, Default, Clone, PartialEq)]
struct Observed {
    buckets: Vec<(String, u64)>,
    sum: f64,
    count: u64,
}

impl Observed {
    fn of(node: &ReplicatedB2buaSut, peer: &str) -> Self {
        let text = node.metrics().prometheus_text();
        let bucket = format!("{FAMILY}_bucket{{peer=\"{peer}\",le=\"");
        let sum = format!("{FAMILY}_sum{{peer=\"{peer}\"}} ");
        let count = format!("{FAMILY}_count{{peer=\"{peer}\"}} ");
        let mut seen = Self::default();
        for line in text.lines() {
            if let Some((le, n)) = line.strip_prefix(&bucket).and_then(|r| r.split_once("\"} ")) {
                seen.buckets.push((le.to_string(), n.parse().expect("a bucket count")));
            } else if let Some(v) = line.strip_prefix(&sum) {
                seen.sum = v.parse().expect("a sum");
            } else if let Some(v) = line.strip_prefix(&count) {
                seen.count = v.parse().expect("a count");
            }
        }
        seen
    }

    /// The observations at or below `le` seconds.
    fn at_or_below(&self, le: &str) -> u64 {
        self.buckets.iter().find(|(at, _)| at == le).map_or(0, |(_, n)| *n)
    }

    /// What was observed since `before`.
    fn since(&self, before: &Self) -> Self {
        let buckets =
            self.buckets.iter().map(|(le, n)| (le.clone(), n - before.at_or_below(le))).collect();
        Self { buckets, sum: self.sum - before.sum, count: self.count - before.count }
    }
}

/// alice calls bob through the proxy and bob answers; once the 200 reached
/// her and the cluster settled, `slow` slows the replication between the
/// primary and its backup, then alice ACKs. Returns her dialog, the
/// primary's and the backup's ordinals, the call's ref, and what the primary
/// observed under its backup from just before the ACK until bob read it.
async fn ack_under(
    c: &mut Cluster,
    slow: impl FnOnce(&mut FailoverHarness, &str, &str),
) -> (Dialog, String, String, String, Observed) {
    let mut call = c.alice.invite(&c.bob).with_sdp(OFFER).through(c.proxy.addr()).send().await;
    let mut uas = c.bob.receive("INVITE").await;
    let (primary, backup) = worker_ordinals(uas.request());
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    c.fh.advance(Duration::from_millis(300)).await;
    let call_ref = c.node(&primary).scan_primary(&primary).pop().expect("the primary holds it");
    let before = Observed::of(c.node(&primary), &backup);
    slow(&mut c.fh, &primary, &backup);
    let dialog = call.ack().await;
    c.bob.receive("ACK").await;
    let observed = Observed::of(c.node(&primary), &backup).since(&before);
    (dialog, primary, backup, call_ref, observed)
}

/// alice hangs up once the replication healed; the call settles to one CDR
/// on a clean cluster, held to its R3 teardown.
async fn ends(mut c: Cluster, mut dialog: Dialog, primary: &str, backup: &str, call_ref: &str) {
    c.fh.heal(primary, backup);
    scenario_harness::callflow::hangup(&mut dialog, &c.bob).await;
    let drained =
        c.fh.settle_terminal(async || c.w_b1.memory_clean() && c.w_b2.memory_clean()).await;
    assert!(drained, "both nodes release the call");
    c.fh.linger_peers(&[&c.alice, &c.bob], Duration::from_secs(3)).await;
    assert_eq!(total_cdrs_for(&[&c.w_b1, &c.w_b2], call_ref), 1, "exactly one CDR");
    assert_call_fully_released(&[&c.w_b1, &c.w_b2], call_ref).await;
    c.fh.tear_down().await;
}

#[tokio::test(start_paused = true)]
async fn a_held_message_observes_the_round_trip_to_its_backup() {
    let mut c = cluster("round-trip-delayed", SyncLevel::Applied).await;
    let (dialog, primary, backup, call_ref, seen) = ack_under(&mut c, |fh, primary, backup| {
        fh.delay(primary, backup, DELAY_MS);
        fh.delay(backup, primary, DELAY_MS);
    })
    .await;
    assert!(seen.count >= 1, "the held ACK observed its wait under peer {backup}: {seen:?}");
    assert_eq!(seen.at_or_below("0.025"), 0, "none shorter than the round trip: {seen:?}");
    assert_eq!(seen.at_or_below("0.05"), seen.count, "none past the round trip: {seen:?}");
    let mean = seen.sum / seen.count as f64;
    assert!((0.040..0.045).contains(&mean), "each wait is the 40 ms round trip: {mean} s");
    ends(c, dialog, &primary, &backup, &call_ref).await;
}

#[tokio::test(start_paused = true)]
async fn a_message_released_at_the_cap_observes_the_cap() {
    let mut c = cluster("round-trip-stalled", SyncLevel::Applied).await;
    let (dialog, primary, backup, call_ref, seen) =
        ack_under(&mut c, |fh, primary, backup| fh.stall(primary, backup)).await;
    assert!(seen.count >= 1, "the ACK held to the cap was observed: {seen:?}");
    assert_eq!(seen.at_or_below("0.09"), 0, "none before the cap: {seen:?}");
    assert_eq!(seen.at_or_below("0.1"), seen.count, "each at the cap: {seen:?}");
    let mean = seen.sum / seen.count as f64;
    assert!((mean - CAP.as_secs_f64()).abs() < 1e-6, "each wait is the cap: {mean} s");
    ends(c, dialog, &primary, &backup, &call_ref).await;
}

#[tokio::test(start_paused = true)]
async fn nothing_is_observed_under_the_off_level() {
    let mut c = cluster("round-trip-off", SyncLevel::Off).await;
    let (dialog, primary, backup, call_ref, _) = ack_under(&mut c, |fh, primary, backup| {
        fh.delay(primary, backup, DELAY_MS);
        fh.delay(backup, primary, DELAY_MS);
    })
    .await;
    let text = c.node(&primary).metrics().prometheus_text();
    assert!(text.contains(&format!("# TYPE {FAMILY} histogram")), "the family is exposed");
    assert_eq!(Observed::of(c.node(&primary), &backup), Observed::default(), "no observation");
    ends(c, dialog, &primary, &backup, &call_ref).await;
}
