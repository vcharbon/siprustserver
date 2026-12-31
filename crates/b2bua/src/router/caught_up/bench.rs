//! The turn of the router loop a catch-up with a backup takes, measured on the
//! real clock: the fence's marks, then the writes drawn, over every call that
//! backup holds. A crate-private test, run by hand on a release build:
//!
//! ```text
//! CAUGHT_UP_BENCH_CALLS=100000 cargo test --release -p b2bua --features media --lib -- --ignored \
//!     --exact router::caught_up::bench::caught_up_bench --nocapture
//! ```

use std::time::{Duration, Instant};

use super::CaughtUpWrites;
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
        let started = Instant::now();
        fence.caught_up("w1", asked);
        let marked = started.elapsed();
        let mut writes = CaughtUpWrites::default();
        let started = Instant::now();
        writes.owed_to(&ctx, "w1");
        let drawn = started.elapsed();
        let started = Instant::now();
        let scanned = ctx.state.backed_by("w0", "w1").len();
        let scan = started.elapsed();
        println!(
            "caught_up_bench calls={calls} round={round} marks_us={} writes_us={} scan_us={} scanned={scanned}",
            marked.as_micros(),
            drawn.as_micros(),
            scan.as_micros()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
