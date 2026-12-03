//! A callee that forks (RFC 3261 §12.1.2) behind address translators, on a
//! side whose source is learned. The first early dialog's ring-back source
//! sends early media from away from the address its description states. The
//! 2xx comes from a second dialog, behind a translator too, and states the
//! side anew. The stale ring-back source sends once more right after the
//! 2xx and stops 0.5 s later; the answering party sends from 20 ms after it.
//! Inside the learning window the relay forwards both to the caller,
//! interleaved, a shape waived on those two streams alone. Past it the
//! answering party is the source held: media crosses both ways with it,
//! and the stale source, sending anew under an SSRC no waiver covers, is
//! refused.

use std::time::Duration;

use media_harness::player::{Script, Verb};
use media_harness::{reference_clip, ClipName};
use media_relay_core::{Side, LEARNING_WINDOW};
use scenario_harness::WaiverScope;

use crate::forked::{answer, Forked, FORK_A, FORK_B};
use crate::learned_source::{routed_with, translated, LEARNED_CALLEE};
use crate::scene::{ALICE_MEDIA, SIDE_A, SIDE_B};

/// Where the first dialog's translator sends its ring-back from.
const RINGBACK_SOURCE: &str = "198.51.100.77:40000";
/// Where the answering dialog's translator sends from.
const ANSWERING_SOURCE: &str = "198.51.100.78:41000";
/// What the stale source sends after the 2xx: 0.5 s at 8 kHz.
const STALE_SAMPLES: usize = 4000;

#[tokio::test(start_paused = true)]
async fn a_stale_ringback_source_stopping_inside_the_window_leaves_the_answering_party_held() {
    let route = |port| routed_with(port, LEARNED_CALLEE);
    let mut forked = Forked::ringing_with("anchored-stale-source", route).await;
    let anchored = &forked.anchored;
    for party in ["ringback-translated", "answering-translated", "relay"] {
        anchored.scene.h.waive(translated(party));
    }
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let ringback_stated = anchored.player("fork-a-stated", FORK_A).await;
    let answering_stated = anchored.player("fork-b-stated", FORK_B).await;
    let ringback = anchored.player("ringback-translated", RINGBACK_SOURCE).await;
    let answering = anchored.player("answering-translated", ANSWERING_SOURCE).await;

    forked.says(183, "fork-a", 1, Some(&answer("fork-a", FORK_A)), &[]).await;
    let early = forked.exchange(&alice, [&ringback, &answering], [true, false]).await;
    assert_eq!(early, [Some(ClipName::Bob), Some(ClipName::Alice), None], "early media");
    forked.says(180, "fork-b", 1, None, &[]).await;
    assert_eq!(forked.callee_side().await, Some(FORK_A.parse().unwrap()), "B states nothing");

    let mut dialog = forked.answers("fork-b", Some(&answer("fork-b", FORK_B))).await;
    assert_eq!(forked.callee_side().await, Some(FORK_B.parse().unwrap()), "the winner's");
    let anchored = &forked.anchored;
    let h = &anchored.scene.h;
    let mut stale = reference_clip(ClipName::Ringback);
    stale.truncate(STALE_SAMPLES);
    let stale_plays = ringback.play(anew(stale), anchored.at(SIDE_B));
    h.advance(Duration::from_millis(20)).await;
    let answering_plays = answering.say(reference_clip(ClipName::Charlie), anchored.at(SIDE_B));
    for ssrc in [ringback.ssrc(), answering.ssrc()] {
        h.waive(both_admitted_in_the_window(ssrc));
    }
    let alice_plays = alice.say(reference_clip(ClipName::Alice), anchored.at(SIDE_A));
    h.advance(Duration::from_secs(2)).await;
    stale_plays.await.unwrap();
    answering_plays.await.unwrap();
    alice_plays.await.unwrap();
    h.advance(LEARNING_WINDOW).await;

    let refused_before = side_b_refused(&forked).await;
    let stale_again = ringback.play(anew(reference_clip(ClipName::Ringback)), anchored.at(SIDE_B));
    let heard = forked.exchange(&alice, [&answering, &ringback], [true, false]).await;
    let stale_sent = stale_again.await.unwrap();
    assert_eq!(heard, [Some(ClipName::Bob), Some(ClipName::Alice), None], "past the window");
    let report = forked.anchored.relay.query(forked.anchored.session()).await.unwrap().unwrap();
    let side_b = report.side(Side::B).unwrap();
    assert_eq!(side_b.learned.rtp, Some(ANSWERING_SOURCE.parse().unwrap()), "held");
    let refused = side_b.counters.dropped_strict_source - refused_before;
    assert!(refused >= stale_sent.packets, "the stale source is refused: {refused}");

    for player in [alice, ringback_stated, answering_stated, ringback, answering] {
        player.stop().await;
    }
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

/// A script that says `samples` under a new SSRC.
fn anew(samples: Vec<i16>) -> Script {
    Script::new().then(Verb::Restart).then(Verb::Say(samples))
}

/// The waiver of the interleaving on the caller's path of the stream `ssrc`
/// sends: inside the window the relay forwards both sources it admits.
fn both_admitted_in_the_window(ssrc: u32) -> WaiverScope {
    let why = "inside the learning window the relay forwards every source it admits";
    WaiverScope::rule("media-ssrc", why).of_kind("interleaved").on_party("relay").on_stream(ssrc)
}

/// The datagrams bob's side has refused as foreign sources so far.
async fn side_b_refused(forked: &Forked) -> u64 {
    let anchored = &forked.anchored;
    let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
    report.side(Side::B).unwrap().counters.dropped_strict_source
}
