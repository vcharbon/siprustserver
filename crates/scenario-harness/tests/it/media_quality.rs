//! The listener judgement as a measure: what a listener lost of what its
//! speaker said, in milliseconds, passes up to 200 ms with its figure in
//! the report, passes past it with a degradation reported, and fails past
//! 500 ms; a run sets other thresholds in one place.

use std::net::SocketAddr;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use scenario_harness::callflow::{self, Call};
use scenario_harness::{
    collected_finding_gates, expect_failure, Harness, ListenerQuality, RunReport, WaiverScope,
};
use sip_net_testkit::{Fate, RfcFinding, SendFate};

/// Alice's and bob's media binds, in the order the media variant binds them.
const ALICE_MEDIA: &str = "127.0.0.1:16384";
const BOB_MEDIA: &str = "127.0.0.1:16386";

/// The transit of the runs' fabric.
const TRANSIT_MS: u64 = 100;

/// A fabric that loses the PCMU packets bob sends alice numbered in any of
/// `lost`, from zero, one of 20 ms each; his RTCP on the same port is
/// delivered.
fn losing_bob(lost: Vec<Range<usize>>) -> SendFate {
    let (bob, alice): (SocketAddr, SocketAddr) =
        (BOB_MEDIA.parse().unwrap(), ALICE_MEDIA.parse().unwrap());
    let sent = Arc::new(AtomicUsize::new(0));
    Arc::new(move |from, to, datagram| {
        let pcmu = datagram.get(1).is_some_and(|marker_and_type| marker_and_type & 0x7f == 0);
        let toward_alice = from == bob && to == alice && pcmu;
        let nth = sent.fetch_add(usize::from(toward_alice), Ordering::SeqCst);
        if toward_alice && lost.iter().any(|range| range.contains(&nth)) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    })
}

/// The harness of a 10 s call whose fabric loses bob's datagrams to alice
/// numbered in `lost`, its media judged with `quality` when given.
fn harness(name: &str, lost: Range<usize>, quality: Option<ListenerQuality>) -> Harness {
    harness_losing(name, vec![lost], quality)
}

/// The harness of a call whose fabric loses bob's datagrams to alice
/// numbered in any of `lost`, its media judged with `quality` when given.
fn harness_losing(
    name: &str,
    lost: Vec<Range<usize>>,
    quality: Option<ListenerQuality>,
) -> Harness {
    let h = Harness::with_transit_delay_and_send_fate(name, TRANSIT_MS, losing_bob(lost));
    if let Some(quality) = quality {
        h.listener_quality(quality);
    }
    h
}

/// A 10 s call between alice and bob on `h`, hung up by alice.
async fn ten_seconds(h: &Harness) {
    talking(h, Duration::from_secs(10)).await;
}

/// A call between alice and bob on `h` that lasts `length` once
/// established, hung up by alice.
async fn talking(h: &Harness, length: Duration) {
    let (alice, bob) = (h.agent_auto("alice").await, h.agent_auto("bob").await);
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    h.advance(length).await;
    callflow::hangup(&mut dialog, &bob).await;
}

/// The run's listener judgement of alice hearing bob, as its report lists it.
fn alice_heard(report: &RunReport) -> RfcFinding {
    heard_by(report, "alice")
}

/// The run's listener judgement of `listener`, as its report lists it.
fn heard_by(report: &RunReport, listener: &str) -> RfcFinding {
    let listened = report.rfc_findings().iter().filter(|f| f.rule.starts_with("listener-"));
    let found = listened.clone().find(|f| f.lane == format!("{listener}-media"));
    found
        .cloned()
        .unwrap_or_else(|| panic!("no judgement of {listener}: {:?}", listened.collect::<Vec<_>>()))
}

/// A call on a lossless fabric in which alice sends `events` telephone
/// events of 100 ms, one a second, then talks 2 s more: what bob lost of
/// her clip, as his judgement reads it, judged with thresholds wide enough
/// that the run passes whatever the figure.
async fn bob_hearing_events(name: &str, events: usize) -> RfcFinding {
    let h = Harness::new(name);
    h.listener_quality(ListenerQuality {
        fails_past: Duration::from_secs(60),
        start_window: Duration::from_secs(60),
        ratio_fails_past: 1000,
        ..ListenerQuality::DEFAULT
    });
    let (alice, bob) = (h.agent_auto("alice").await, h.agent_auto("bob").await);
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    for _ in 0..events {
        h.advance(Duration::from_secs(1)).await;
        alice.media().event(5, Duration::from_millis(100));
    }
    h.advance(Duration::from_secs(2)).await;
    callflow::hangup(&mut dialog, &bob).await;
    heard_by(&h.finish().await, "bob")
}

#[tokio::test(start_paused = true)]
async fn five_telephone_events_cost_a_lossless_listener_nothing() {
    let heard = bob_hearing_events("media-quality-five-events", 5).await;
    assert!(
        heard.detail.starts_with("bob heard alice's clip in its call 1: 0 ms lost"),
        "{heard:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn ten_telephone_events_cost_a_lossless_listener_nothing() {
    let heard = bob_hearing_events("media-quality-ten-events", 10).await;
    assert!(
        heard.detail.starts_with("bob heard alice's clip in its call 1: 0 ms lost"),
        "{heard:?}"
    );
}

/// Alice holds the call and resumes it twice over a fabric of 100 ms a
/// hop: bob owes her nothing while she holds, from her hold until the
/// exchange that resumes is in force for her, so the re-offers' round trips
/// cost neither listener anything.
#[tokio::test(start_paused = true)]
async fn two_holds_and_resumes_cost_a_lossless_listener_nothing() {
    let h = harness("media-quality-two-holds", 0..0, None);
    let (alice, bob) = (h.agent_auto("alice").await, h.agent_auto("bob").await);
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    for _ in 0..2 {
        h.advance(Duration::from_secs(2)).await;
        callflow::hold(&mut dialog, &bob).await;
        h.advance(Duration::from_secs(2)).await;
        callflow::resume(&mut dialog, &bob).await;
    }
    h.advance(Duration::from_secs(2)).await;
    callflow::hangup(&mut dialog, &bob).await;
    let report = h.finish().await;
    for (listener, speaker) in [("alice", "bob"), ("bob", "alice")] {
        let heard = heard_by(&report, listener);
        let lossless = format!("{listener} heard {speaker}'s clip in its call 1: 0 ms lost");
        assert!(heard.detail.starts_with(&lossless), "{heard:?}");
    }
}

/// Alice restarts her stream five times, a little over a second apart
/// (RFC 3550 §8): each restart's first frame leaves at its own pace, and
/// what she said is what she sent.
#[tokio::test(start_paused = true)]
async fn five_stream_restarts_cost_a_lossless_listener_nothing() {
    let h = Harness::new("media-quality-five-restarts");
    let (alice, bob) = (h.agent_auto("alice").await, h.agent_auto("bob").await);
    let mut dialog = Call::new(&alice, &bob, bob.addr()).with_media().establish().await;
    for _ in 0..5 {
        h.advance(Duration::from_millis(1010)).await;
        alice.media().restart();
    }
    h.advance(Duration::from_secs(2)).await;
    callflow::hangup(&mut dialog, &bob).await;
    let heard = heard_by(&h.finish().await, "bob");
    assert!(
        heard.detail.starts_with("bob heard alice's clip in its call 1: 0 ms lost"),
        "{heard:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_listener_that_lost_100_ms_passes_with_its_figure_in_the_report() {
    let h = harness("media-quality-100-ms", 100..105, None);
    ten_seconds(&h).await;
    let report = h.finish().await;
    let heard = alice_heard(&report);
    assert!(heard.advisory, "{heard:?}");
    assert!(heard.detail.starts_with("alice heard bob's clip in its call 1: "), "{heard:?}");
    assert!(
        heard.detail.contains("(100 ms never heard, 0 ms heard silent or unclear)"),
        "{heard:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_listener_that_lost_300_ms_passes_degraded_and_the_collecting_finish_returns_it_advisory()
{
    let h = harness("media-quality-300-ms", 100..115, None);
    ten_seconds(&h).await;
    let (report, findings) = h.finish_collecting().await;
    let degraded = "degraded: alice heard bob's clip in its call 1: ";
    let returned: Vec<&RfcFinding> =
        findings.iter().filter(|f| f.detail.starts_with(degraded)).collect();
    assert_eq!(returned.len(), 1, "{findings:?}");
    assert!(returned[0].advisory, "{findings:?}");
    assert!(!collected_finding_gates(returned[0]), "{findings:?}");
    assert!(findings.iter().all(|f| f.advisory), "{findings:?}");
    let heard = alice_heard(&report);
    assert!(heard.detail.contains("(300 ms never heard"), "{heard:?}");
    assert!(heard.detail.ends_with("past the 200 ms that pass unnoticed"), "{heard:?}");
}

#[tokio::test(start_paused = true)]
async fn a_listener_that_lost_600_ms_fails_the_run_with_the_figure_and_the_threshold() {
    let failed = expect_failure(async {
        let h = harness("media-quality-600-ms", 100..130, None);
        ten_seconds(&h).await;
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("the listener judgement failed"), "{}", failed.panic);
    assert!(failed.panic.contains("(600 ms never heard"), "{}", failed.panic);
    assert!(failed.panic.contains("past the 500 ms the judgement accepts"), "{}", failed.panic);
    assert!(!failed.panic.contains("bob heard"), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn a_run_that_tightens_the_thresholds_fails_a_listener_that_lost_100_ms() {
    let tight = ListenerQuality {
        reported_up_to: Duration::from_millis(40),
        fails_past: Duration::from_millis(80),
        ..ListenerQuality::DEFAULT
    };
    let failed = expect_failure(async move {
        let h = harness("media-quality-tightened", 100..105, Some(tight));
        ten_seconds(&h).await;
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("(100 ms never heard"), "{}", failed.panic);
    assert!(failed.panic.contains("past the 80 ms the judgement accepts"), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn a_run_that_widens_the_thresholds_passes_a_listener_that_lost_600_ms() {
    let wide = ListenerQuality {
        fails_past: Duration::from_secs(1),
        ratio_fails_past: 100,
        ..ListenerQuality::DEFAULT
    };
    let h = harness("media-quality-widened", 100..130, Some(wide));
    ten_seconds(&h).await;
    let heard = alice_heard(&h.finish().await);
    assert!(heard.detail.starts_with("degraded: "), "{heard:?}");
    assert!(heard.detail.contains("(600 ms never heard"), "{heard:?}");
}

#[tokio::test(start_paused = true)]
async fn a_waiver_of_the_listener_judgement_passes_a_listener_that_lost_600_ms() {
    let h = harness("media-quality-waived", 100..130, None);
    let why = "the fabric loses 600 ms of bob's media toward alice by design";
    h.waive(WaiverScope::rule("listener-heard", why).on_party("alice"));
    ten_seconds(&h).await;
    let heard = alice_heard(&h.finish().await);
    assert!(heard.advisory, "{heard:?}");
    assert!(heard.detail.starts_with("waived: alice heard bob's clip"), "{heard:?}");
}

#[tokio::test(start_paused = true)]
async fn a_waiver_of_the_listener_judgement_for_another_listener_leaves_the_failure() {
    let failed = expect_failure(async {
        let h = harness("media-quality-waived-elsewhere", 100..130, None);
        h.waive(WaiverScope::rule("listener-heard", "bob's subject").on_party("bob"));
        ten_seconds(&h).await;
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("(600 ms never heard"), "{}", failed.panic);
}

#[tokio::test(start_paused = true)]
async fn a_listener_whose_first_300_ms_are_cut_passes_degraded() {
    let h = harness("media-quality-cut-at-the-start", 0..15, None);
    ten_seconds(&h).await;
    let heard = alice_heard(&h.finish().await);
    assert!(heard.detail.starts_with("degraded: "), "{heard:?}");
    assert!(
        heard.detail.contains("(300 ms never heard, 0 ms heard silent or unclear)"),
        "{heard:?}"
    );
    assert!(
        heard.detail.contains("; cut at the start 300 ms, lost in the middle 0 ms"),
        "{heard:?}"
    );
    assert!(heard.detail.ends_with("past the 200 ms that pass unnoticed"), "{heard:?}");
}

/// The cut at the start is judged against its own window: 600 ms cut fails
/// the run, the message giving the figure and the window.
#[tokio::test(start_paused = true)]
async fn a_listener_whose_first_600_ms_are_cut_fails_with_the_figure_and_the_start_window() {
    let failed = expect_failure(async {
        let h = harness("media-quality-cut-600-ms", 0..30, None);
        ten_seconds(&h).await;
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("the listener judgement failed"), "{}", failed.panic);
    assert!(failed.panic.contains("cut at the start 600 ms"), "{}", failed.panic);
    assert!(failed.panic.contains("past the 500 ms start window"), "{}", failed.panic);
}

/// The start window is set in the one place: widened to 1 s, a cut of
/// 600 ms is a degradation.
#[tokio::test(start_paused = true)]
async fn a_run_that_widens_the_start_window_passes_a_listener_whose_first_600_ms_are_cut() {
    let wide = ListenerQuality { start_window: Duration::from_secs(1), ..ListenerQuality::DEFAULT };
    let h = harness("media-quality-start-window-widened", 0..30, Some(wide));
    ten_seconds(&h).await;
    let heard = alice_heard(&h.finish().await);
    assert!(heard.detail.starts_with("degraded: "), "{heard:?}");
    assert!(heard.detail.contains("cut at the start 600 ms, lost in the middle 0 ms"), "{heard:?}");
}

/// The loss in the middle is split from the cut, and the longest silence
/// one loss made is shown: 100 ms then 200 ms lost.
#[tokio::test(start_paused = true)]
async fn two_losses_in_the_middle_show_their_sum_and_the_longest_silence() {
    let h = harness_losing("media-quality-two-losses", vec![100..105, 200..210], None);
    ten_seconds(&h).await;
    let heard = alice_heard(&h.finish().await);
    assert!(heard.detail.starts_with("degraded: "), "{heard:?}");
    assert!(
        heard.detail.contains("cut at the start 0 ms, lost in the middle 300 ms ("),
        "{heard:?}"
    );
    assert!(heard.detail.contains("longest silence 200 ms"), "{heard:?}");
}

/// A loss past the 200 ms floor is judged by its share of what was owed
/// too: 300 ms of a call of about 5 s is about 6 %, past the 5 % the
/// measure accepts, so the run fails though 300 ms alone is a degradation.
#[tokio::test(start_paused = true)]
async fn a_loss_of_300_ms_in_a_short_call_fails_by_its_ratio() {
    let failed = expect_failure(async {
        let h = harness("media-quality-ratio-fails", 100..115, None);
        talking(&h, Duration::from_millis(2500)).await;
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("lost in the middle 300 ms ("), "{}", failed.panic);
    assert!(
        failed.panic.contains("% of what it owed lost in the middle, past the 5.0 % the measure"),
        "{}",
        failed.panic
    );
}

/// A loss of about 2 % over a long call, past the floor, is a degradation:
/// 400 ms of about 20 s.
#[tokio::test(start_paused = true)]
async fn a_loss_of_2_percent_over_a_long_call_passes_degraded_with_its_ratio() {
    let h = harness("media-quality-ratio-degraded", 100..120, None);
    talking(&h, Duration::from_secs(20)).await;
    let heard = alice_heard(&h.finish().await);
    assert!(heard.detail.starts_with("degraded: "), "{heard:?}");
    assert!(
        heard.detail.contains("lost in the middle 400 ms (2.0 % of what it owed)"),
        "{heard:?}"
    );
}
