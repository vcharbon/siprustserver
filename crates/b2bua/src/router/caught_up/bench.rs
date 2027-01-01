//! The batches a catch-up with a backup takes of the router loop, measured on
//! the real clock over every call that backup backs: the longest, and the whole.
//! A crate-private test, run by hand on a release build:
//!
//! ```text
//! CAUGHT_UP_BENCH_CALLS=100000 cargo test --release -p b2bua --features media --lib -- --ignored \
//!     --exact router::caught_up::bench::caught_up_bench --nocapture
//! ```

use std::time::{Duration, Instant};

use super::CaughtUp;
use crate::router::test_support::{answered, node_with};
use crate::store::CallTopology;

#[tokio::test]
#[ignore = "bench: a catch-up with the backup of many calls, run by hand"]
async fn caught_up_bench() {
    let calls: usize =
        std::env::var("CAUGHT_UP_BENCH_CALLS").ok().and_then(|n| n.parse().ok()).unwrap_or(100_000);
    let n = node_with("w0", |_| {}).await;
    let ctx = n.core.router_ctx().clone();
    let fence = ctx.thaw.clone().expect("a replicated node has its fence");
    for i in 0..calls {
        let call = answered("w0", "w1", &format!("bench-{i}-a84b4c76e66710"));
        ctx.state.create(call, Some(CallTopology::new("w0", "w1", 1, 0)));
    }
    for round in 0..3 {
        let asked = fence.stream_opening("w1");
        let mut caught_up = CaughtUp::default();
        caught_up.answered("w1".into(), asked);
        let (mut batches, mut longest, whole) = (0, Duration::ZERO, Instant::now());
        while caught_up.due() {
            let started = Instant::now();
            caught_up.step(&ctx).await;
            longest = longest.max(started.elapsed());
            batches += 1;
        }
        println!(
            "caught_up_bench calls={calls} round={round} batches={batches} longest_us={} whole_us={}",
            longest.as_micros(),
            whole.elapsed().as_micros()
        );
    }
}
