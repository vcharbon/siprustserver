//! A callee side closed at a 2xx whose description the stack does not hold
//! (a dialog dropped past the cap that answers with none): no media crosses
//! either way, to the winner or to the fork attached last, until a re-offer
//! of either party opens the side again at the winner's new description.

use media_harness::player::{Player, Script, Verb};
use media_harness::{reference_clip, ClipName};
use scenario_harness::{Dialog, ServerTxn, WaiverScope};

use b2bua::anchor::EARLY_DIALOGS_TRACKED;

use crate::forked::{answer, Forked, FORK_A};
use crate::scene::{ALICE_MEDIA, HOP, OFFER, SIDE_A, SIDE_B};

/// The media address of the fork the callee side is attached to last.
const FORK_LAST: &str = "198.51.100.38:5004";

/// Alice's offer, version `version`.
fn alice_v(version: u32) -> String {
    OFFER.replace("2890844526 2890844526", &format!("2890844526 {version}"))
}

/// The winner's description, version 2.
fn winner_again() -> String {
    answer("fork-0", FORK_A).replace("2808844564 2808844564", "2808844564 2808844565")
}

/// Fork 0 states its description, then eight more dialogs, the last at
/// [`FORK_LAST`]: fork 0 is dropped past the cap; then it answers 200
/// with no description, and the callee side is closed.
async fn closed_at_the_answer(forked: &mut Forked) -> Dialog {
    forked.says(183, "fork-0", 1, Some(&answer("fork-0", FORK_A)), &[]).await;
    for n in 1..=EARLY_DIALOGS_TRACKED {
        let tag = format!("fork-{n}");
        let at = format!("198.51.100.{}:5004", 30 + n);
        forked.says(183, &tag, 1, Some(&answer(&tag, &at)), &[]).await;
    }
    let dialog = forked.answers("fork-0", None).await;
    let closed = forked.anchored.scene.b2bua.metrics().early_answers_closed_total();
    assert_eq!(closed, 1, "the side closed at the answer, counted");
    dialog
}

/// Each of alice, the winner and the fork attached last that is
/// `speaking` plays a new stream, alice's to side A and the forks' to side
/// B, for 2 s: the clip each was judged to hear meanwhile, alice's first.
async fn speak(
    forked: &Forked,
    players: [&Player; 3],
    speaking: [bool; 3],
) -> [Option<ClipName>; 3] {
    let clips = [ClipName::Alice, ClipName::Bob, ClipName::Charlie];
    let before = players.map(|p| p.heard().pcm.len());
    let mut plays = Vec::new();
    for (i, ((player, clip), speaks)) in players.iter().zip(clips).zip(speaking).enumerate() {
        if !speaks {
            continue;
        }
        let to = forked.anchored.at(if i == 0 { SIDE_A } else { SIDE_B });
        let script = Script::new().then(Verb::Restart).then(Verb::Say(reference_clip(clip)));
        plays.push(player.play(script, to));
    }
    forked.anchored.scene.h.advance(std::time::Duration::from_secs(2)).await;
    for play in plays {
        play.await.unwrap();
    }
    forked.anchored.scene.h.advance(HOP * 2).await;
    let options = media_harness::ClassifyOptions::default();
    let mut heard = [None; 3];
    for (slot, (player, from)) in heard.iter_mut().zip(players.iter().zip(before)) {
        let fresh = player.heard().pcm;
        *slot = media_harness::classify(fresh.get(from..).unwrap_or_default(), &options).matched;
    }
    heard
}

/// The three speak on the closed side and none hears anything. The media
/// rules hold the winner's answer in force on a side the core closed, so
/// the measure counts what the relay keeps of alice's and the winner's
/// streams, none of it forwarded, a cut at the start past its window,
/// charged to the relay as `cut-at-start`: that shape is waived on these
/// two streams alone ([`waive_until_opened`]). Each speaks a new stream
/// once the side opens again, held to the suite's strict measure. The fork
/// attached last is in force no more, and the relay owes nothing of its
/// stream.
async fn nothing_crosses(forked: &Forked, players: [&Player; 3]) {
    let heard = speak(forked, players, [true; 3]).await;
    assert_eq!(heard, [None, None, None], "closed: nothing crosses either way");
}

/// The waivers of the cut [`nothing_crosses`] counts on the streams of
/// alice and the winner, of what reached the relay up to the 200 to
/// `opening`, the B2BUA's re-INVITE that opens the side, reaching the
/// B2BUA, given once it has.
fn waive_until_opened(forked: &Forked, [alice, winner, _]: [&Player; 3], opening: &ServerTxn) {
    let why = "the media rules hold the winner's answer in force on a side the core closed";
    for player in [alice, winner] {
        let waiver = WaiverScope::rule("media-pass-through", why).on_party("relay");
        let waiver = waiver.cut_until_answered(opening.transaction());
        forked.anchored.scene.h.waive(waiver.on_stream(player.ssrc()));
    }
}

/// The three players: alice, the winner at fork A's address, the fork
/// attached last.
async fn players(forked: &Forked) -> [Player; 3] {
    [
        forked.anchored.player("alice-media", ALICE_MEDIA).await,
        forked.anchored.player("fork-a-media", FORK_A).await,
        forked.anchored.player("fork-last-media", FORK_LAST).await,
    ]
}

#[tokio::test(start_paused = true)]
async fn a_closed_side_carries_nothing_until_the_callers_re_offer_opens_it() {
    let mut forked = Forked::ringing("anchored-forked-closed-caller-reopens").await;
    let [alice, winner, last] = players(&forked).await;
    let mut dialog = closed_at_the_answer(&mut forked).await;
    nothing_crosses(&forked, [&alice, &winner, &last]).await;
    let scene = &forked.anchored.scene;
    let mut reinvite = dialog.reinvite(Some(&alice_v(2890844527))).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(&winner_again()).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    waive_until_opened(&forked, [&alice, &winner, &last], &uas);
    scene.h.advance(HOP).await;
    let heard = speak(&forked, [&alice, &winner, &last], [true, true, false]).await;
    assert_eq!(heard, [Some(ClipName::Bob), Some(ClipName::Alice), None], "open at the winner");
    for player in [alice, winner, last] {
        player.stop().await;
    }
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_closed_side_is_opened_by_the_callees_re_offer() {
    let mut forked = Forked::ringing("anchored-forked-closed-callee-reopens").await;
    let [alice, winner, last] = players(&forked).await;
    let mut dialog = closed_at_the_answer(&mut forked).await;
    nothing_crosses(&forked, [&alice, &winner, &last]).await;
    let mut bobs = forked.uas.dialog();
    let scene = &forked.anchored.scene;
    let mut reinvite = bobs.reinvite(Some(&winner_again())).await;
    let mut alices = scene.alice.receive("INVITE").await;
    alices.respond(200, "OK").with_sdp(&alice_v(2890844527)).await;
    reinvite.expect(200).await;
    bobs.ack(None).await;
    scene.alice.receive("ACK").await;
    waive_until_opened(&forked, [&alice, &winner, &last], &alices);
    scene.h.advance(HOP).await;
    let heard = speak(&forked, [&alice, &winner, &last], [true, true, false]).await;
    assert_eq!(heard, [Some(ClipName::Bob), Some(ClipName::Alice), None], "open at the winner");
    for player in [alice, winner, last] {
        player.stop().await;
    }
    forked.anchored.scene.hangup(&mut dialog).await;
    forked.anchored.finish().await;
}
