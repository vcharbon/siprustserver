//! What the calls that share a replication stream wait while one call writes a
//! large record at every turn: the time from a small call's write to its
//! replica on the backup, over loopback TCP, alone and beside the large one;
//! and the time one encoding and one decoding of that record hold a thread.
//! Run by hand on a release build:
//!
//! ```text
//! cargo test --release -p b2bua --features media --lib -- --ignored --exact \
//!     repl::real_transport_tests::large_record_bench::large_record_bench --nocapture
//! ```

use std::time::Instant;

use super::*;

/// The small calls written in one run, one each [`EVERY`].
const SMALL: usize = 2_000;
const EVERY: Duration = Duration::from_millis(1);

/// A placed body of `call`, its legs repeated until it weighs `bytes`.
fn weighing(bytes: usize) -> (String, Vec<u8>) {
    let mut call = crate::router::test_support::answered("w0", "w1", "large");
    let one = crate::store::envelope::placed_body(&call).unwrap().len();
    call.b_legs = vec![call.a_leg.clone()];
    let leg = crate::store::envelope::placed_body(&call).unwrap().len() - one;
    call.b_legs = vec![call.a_leg.clone(); bytes.saturating_sub(one) / leg];
    let started = Instant::now();
    let body = crate::store::envelope::placed_body(&call).unwrap();
    let encoded = started.elapsed();
    let started = Instant::now();
    crate::store::envelope::decode(&call::MsgpackCodec::new(), &body).expect("decodes");
    println!(
        "large_record_bench bytes={} encode_us={} decode_us={}",
        body.len(),
        encoded.as_micros(),
        started.elapsed().as_micros()
    );
    (call.call_ref, body)
}

/// The waits of [`SMALL`] small writes, in order, beside a large call written
/// each `every`, if any.
async fn waits(large: Option<(&(String, Vec<u8>), Duration)>) -> Vec<Duration> {
    let clock = Clock::system();
    let net = RealReplicationNetwork::new();
    let (w0, addr) = spawn_primary("w0", &net, &clock).await;
    let w1 = ReplicatingCallStore::with_changelog(Changelog::new(1, clock.clone()), clock.clone());
    let (_cancel, _metrics) =
        spawn_puller("w1", "w0", addr, &net, &w1, repl_net::frame::Partition::Bak);
    let writer = large.map(|((call_ref, body), every)| {
        let (store, call_ref, body) = (w0.clone(), call_ref.clone(), body.clone());
        shared_loop::AbortOnDrop(tokio::spawn(async move {
            for gen in 1..=i64::MAX {
                store
                    .put_call(PRI, "w0", &call_ref, body.clone(), &[], 600_000, gen, 0, &fwd("w1"))
                    .await
                    .unwrap();
                tokio::time::sleep(every).await;
            }
        }))
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut waits = Vec::new();
    for nth in 0..SMALL {
        let call_ref = format!("w0|small-{nth}|tag");
        let started = Instant::now();
        let body = vec![1; 5_600];
        w0.put_call(PRI, "w0", &call_ref, body, &[], 600_000, 1, 0, &fwd("w1")).await.unwrap();
        while w1.current_cv(BAK, "w0", &call_ref).is_none() {
            tokio::task::yield_now().await;
        }
        waits.push(started.elapsed());
        tokio::time::sleep(EVERY).await;
    }
    drop(writer);
    waits.sort();
    waits
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "bench: small calls beside a large record on one stream, run by hand"]
async fn large_record_bench() {
    let (at_cap, twice) = (weighing(700_000), weighing(1_400_000));
    let ms = Duration::from_millis;
    for (name, large) in [
        ("alone", None),
        ("0.7MB/20ms", Some((&at_cap, ms(20)))),
        ("1.4MB/20ms", Some((&twice, ms(20)))),
        ("1.4MB/1ms", Some((&twice, ms(1)))),
    ] {
        let waits = waits(large).await;
        let at = |pct: usize| waits[(waits.len() - 1) * pct / 100].as_micros();
        println!(
            "large_record_bench beside={name} p50_us={} p99_us={} max_us={}",
            at(50),
            at(99),
            at(100)
        );
    }
}
