//! The survivor's pass over a departed primary's partition, measured on the
//! real clock: its wall and CPU time, and the peak resident set over the
//! stored partition. Each call is answered and counted on one id, its stored
//! body about 5.6 kB (`reclaim::bulk::bench`'s quiet shape). A crate-private
//! test, since it drives the pass itself; run by hand on a release build:
//!
//! ```text
//! REFRESH_BENCH_CALLS=90000 cargo test --release -p b2bua --lib -- --ignored \
//!     --exact router::survivor_refresh::bench::survivor_refresh_bench --nocapture
//! ```

use std::time::{Duration, Instant};

use call::{CallLimiterState, CallModelState, LimiterEntry};

use super::pass;
use crate::router::reclaim::{answered_trunk_call, status_kb, Shape};
use crate::router::test_support::node;
use crate::store::{CallStore, PartitionRole, PutOpts};

/// The calling thread's CPU time, from its scheduler statistics.
fn thread_cpu_ns() -> u64 {
    let text = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    text.split_whitespace().next().and_then(|ns| ns.parse().ok()).unwrap_or(0)
}

#[test]
#[ignore = "bench: the survivor's refresh pass over a large partition, run by hand"]
fn survivor_refresh_bench() {
    let calls: usize =
        std::env::var("REFRESH_BENCH_CALLS").ok().and_then(|n| n.parse().ok()).unwrap_or(10_000);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let n = node("w1").await;
        let ctx = n.core.router_ctx().clone();
        n.membership.add(topology::Peer::new("w0", "w0"));
        tokio::time::sleep(Duration::from_millis(500)).await;
        n.membership.remove("w0");
        tokio::time::sleep(Duration::from_millis(500)).await;

        let codec = call::MsgpackCodec::new();
        let opts = PutOpts::default();
        let mut body_bytes = 0;
        for i in 0..calls {
            let mut call = answered_trunk_call(i, Shape::Quiet);
            call.state = CallModelState::Active;
            let entries = vec![LimiterEntry { id: "trunk".into(), limit: 1_000_000 }];
            call.limiter = CallLimiterState::admitted(format!("k{i}"), 1, entries);
            let body = crate::store::envelope::encode(&codec, None, &call).expect("a body");
            body_bytes = body.len();
            let put = n.store.put_call(
                PartitionRole::Backup,
                "w0",
                &call.call_ref,
                body,
                &[],
                600_000,
                1,
                0,
                &opts,
            );
            put.await.expect("the body is stored");
        }
        let rss_seeded_kb = status_kb("VmRSS:");
        let _ = std::fs::write("/proc/self/clear_refs", "5");

        let (cpu_before, started) = (thread_cpu_ns(), Instant::now());
        pass(ctx.clone(), Duration::ZERO).await;
        let (cpu, wall) = (thread_cpu_ns() - cpu_before, started.elapsed());
        let rss_peak_kb = status_kb("VmHWM:");

        println!("survivor_refresh_bench calls={calls} body_bytes={body_bytes}");
        println!(
            "  pass_wall_ms={} pass_cpu_ms={} cpu_per_call_us={:.1} due_after={}",
            wall.as_millis(),
            cpu / 1_000_000,
            cpu as f64 / 1e3 / calls as f64,
            ctx.limiter.refreshes_due()
        );
        println!(
            "  rss_mb: seeded={} peak_in_pass={} (peak - seeded = {})",
            rss_seeded_kb / 1024,
            rss_peak_kb / 1024,
            rss_peak_kb.saturating_sub(rss_seeded_kb) / 1024
        );
    });
}
