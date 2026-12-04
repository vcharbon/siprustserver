//! The message budget of a Call-ID on a node of two homes (ADR-0063 §3,
//! ADR-0076 §4): each home counts a Call-ID on its own, and a trip on one
//! home ends a call only through a leg of that home holding the Call-ID. A
//! party of one network flooding the node's home on its own network with the
//! Call-ID or the call mark of a leg of the other network trips that home's
//! count, is muted there, and ends nothing of the call.

use std::net::SocketAddr;
use std::time::Duration;

use scenario_harness::Agent;

use super::wrong_home::{answered, answers, hang_up, routes, waive_writing, Stated};
use super::{TwoHomes, HOME_NORTH, NORTH, SOUTH};

/// The Call-ID budget each scenario runs under: far above what the call's
/// setup and teardown put on any Call-ID of a home, far below the flood.
const BUDGET: u64 = 60;

/// The requests a flood sends: answered one for one, they pass the budget.
const FLOOD: u32 = 40;

/// A node of two homes under [`BUDGET`], its keepalive and reaper out of the
/// way.
async fn start(name: &str) -> TwoHomes {
    TwoHomes::start_with(name, routes, |sut| {
        sut.tune(|c| {
            c.max_messages_per_call_id = BUDGET;
            c.keepalive_interval_sec = 3_600;
            c.reaper_sweep_interval_sec = 3_600;
        })
    })
    .await
}

/// `from` sends `home` the [`FLOOD`] requests `request` writes, one per CSeq
/// past `base`; the statuses of the answers it got.
async fn flood(
    run: &TwoHomes,
    from: &Agent,
    home: SocketAddr,
    base: u32,
    request: impl Fn(u32) -> Vec<u8>,
) -> Vec<u16> {
    for cseq in base + 1..=base + FLOOD {
        from.try_send_datagram(&request(cseq), home).await.expect("the request leaves");
    }
    run.h.advance(Duration::from_millis(500)).await;
    answers(from).await
}

/// The flood was answered 481 until its home's count tripped and muted the
/// Call-ID there, and the trip ended no call: nothing reached alice or bob.
async fn assert_tripped_and_lived(run: &TwoHomes, statuses: &[u16]) {
    let flood = usize::try_from(FLOOD).expect("FLOOD fits usize");
    assert!(statuses.iter().all(|s| *s == 481), "each answer is a 481: {statuses:?}");
    assert!(statuses.len() < flood, "the flood's tail is muted: {} of {flood}", statuses.len());
    assert!(run.sut.txn_metrics().message_budget_trips() >= 1, "the flooded home's count trips");
    assert_eq!(run.sut.metrics().message_budget_trips(), 0, "the trip ends no call");
    assert!(run.alice.take_queued().await.is_none(), "nothing reaches alice");
    assert!(run.bob.take_queued().await.is_none(), "nothing reaches bob");
}

/// carol floods the south home with INFOs in alice's dialog, under alice's
/// Call-ID and to the target bearing her leg's call mark: the south home's
/// count of alice's Call-ID trips, and alice's leg, on the north home, and
/// the call live on until alice hangs up.
#[tokio::test(start_paused = true)]
async fn the_callers_call_id_flooded_on_the_other_home_ends_nothing() {
    let run = start("two-homes-budget-callers-call-id").await;
    waive_writing(&run, "carol");
    let (stated, mut dialog) = answered(&run).await;
    let south = run.sut.home_addr(SOUTH);
    let base = dialog.local_cseq();
    let statuses = flood(&run, &run.carol, south, base, |cseq| {
        stated.info(&stated.alices_target, &run.carol, cseq, &format!("call-id-{cseq}"))
    })
    .await;
    assert_tripped_and_lived(&run, &statuses).await;
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// carol floods the south home with INFOs bearing alice's leg's call mark
/// under a Call-ID no leg holds: the trip names the call through the mark
/// alone, and ends nothing of it.
#[tokio::test(start_paused = true)]
async fn a_call_mark_flooded_on_the_other_home_ends_nothing() {
    let run = start("two-homes-budget-call-mark").await;
    waive_writing(&run, "carol");
    let (stated, mut dialog) = answered(&run).await;
    let south = run.sut.home_addr(SOUTH);
    let base = dialog.local_cseq();
    let forged = stated.under_call_id("forged-1555");
    let statuses = flood(&run, &run.carol, south, base, |cseq| {
        forged.info(&stated.alices_target, &run.carol, cseq, &format!("mark-{cseq}"))
    })
    .await;
    assert_tripped_and_lived(&run, &statuses).await;
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}

/// An INFO dave writes under the Call-ID of bob's leg, which lives on the
/// south home, to a Request-URI bearing no call mark.
fn unmarked_info(dave: &Agent, call_id: &str, cseq: u32) -> Vec<u8> {
    format!(
        "INFO sip:1555@{HOME_NORTH} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {via};branch=z9hG4bK-unmarked-{cseq}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:1555@{via}>;tag=dave-1555\r\n\
         To: <sip:1555@{HOME_NORTH}>;tag=node-1555\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq} INFO\r\n\
         Content-Length: 0\r\n\r\n",
        via = dave.addr(),
    )
    .into_bytes()
}

/// dave floods the north home with INFOs under the Call-ID of bob's leg,
/// which lives on the south home, bearing no call mark: each is found by its
/// Call-ID alone and answered 481 from the north home, whose count of that
/// Call-ID trips, and bob's leg and the call live on.
#[tokio::test(start_paused = true)]
async fn the_dialled_legs_call_id_flooded_on_the_other_home_ends_nothing() {
    let run = start("two-homes-budget-dialled-call-id").await;
    waive_writing(&run, "dave");
    let (stated, mut dialog) = answered(&run).await;
    let north = run.sut.home_addr(NORTH);
    let statuses = flood(&run, &run.dave, north, 1, |cseq| {
        unmarked_info(&run.dave, &stated.bobs_call_id, cseq)
    })
    .await;
    assert_tripped_and_lived(&run, &statuses).await;
    hang_up(&run, &mut dialog).await;
    run.finish().await;
}
