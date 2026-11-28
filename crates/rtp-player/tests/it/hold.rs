//! A held play sends nothing until the player resumes it; a stop ends a
//! play in mid-stream.

use rtp_player::{Script, Verb};

use crate::scene::{addr, advance, fabric, ms, single, ALICE, BOB, HOP};

#[tokio::test(start_paused = true)]
async fn a_held_play_waits_for_its_resume_and_then_starts_a_talkspurt() {
    let net = fabric();
    let alice = single(&net, ALICE).await;
    let bob = single(&net, BOB).await;
    let script = Script::say(vec![0; 800]).then(Verb::Hold).then(Verb::Say(vec![0; 800]));
    let plays = alice.play(script, addr(BOB));
    advance(ms(5000)).await;
    assert_eq!(bob.heard().packets, 5, "the first say, then nothing while held");
    assert!(!plays.is_finished());

    assert!(alice.resume());
    advance(ms(100) + HOP).await;
    let sent = plays.await.unwrap();
    assert_eq!(sent.packets, 10);
    let heard = bob.stop().await;
    assert_eq!(heard.packets, 10);
    assert_eq!(heard.streams[0].talkspurts, 2, "the say before the hold and the one after");
    assert!(!alice.resume(), "nothing held");
    alice.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_stop_ends_a_play_waiting_out_a_silence_at_once() {
    let net = fabric();
    let alice = single(&net, ALICE).await;
    let bob = single(&net, BOB).await;
    let script = Script::say(vec![0; 160]).then(Verb::Silence(ms(60_000)));
    let plays = alice.play(script, addr(BOB));
    advance(ms(1000)).await;
    let stopped_at = tokio::time::Instant::now();
    alice.stop().await;
    assert_eq!(plays.await.unwrap().packets, 1);
    assert_eq!(tokio::time::Instant::now(), stopped_at, "not at the silence's end");
    bob.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_stop_ends_a_play_in_mid_stream() {
    let net = fabric();
    let alice = single(&net, ALICE).await;
    let bob = single(&net, BOB).await;
    let plays = alice.say(vec![0; 16_000], addr(BOB));
    advance(ms(490)).await;
    alice.stop().await;
    let sent = plays.await.unwrap();
    assert_eq!(sent.packets, 25, "the frames of 0..=480 ms");
    advance(ms(1000)).await;
    assert_eq!(bob.stop().await.packets, 25);
}
