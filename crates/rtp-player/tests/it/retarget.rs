//! A far address changed while a play runs, as a re-offer moves the far
//! party: the packets from then on go to the new address, in the same
//! stream, the sequence and the talkspurt going on.

use media_harness::{reference_clip, ClipName};

use crate::scene::{addr, advance, fabric, ms, single, ALICE, BOB, CAROL, HOP};

#[tokio::test(start_paused = true)]
async fn a_far_address_changed_in_mid_stream_takes_the_rest_of_the_play() {
    let net = fabric();
    let alice = single(&net, ALICE).await;
    let bob = single(&net, BOB).await;
    let carol = single(&net, CAROL).await;

    let plays = alice.say(reference_clip(ClipName::Alice), addr(BOB));
    advance(ms(990)).await;
    alice.retarget(addr(CAROL));
    advance(ms(1010)).await;
    let sent = plays.await.unwrap();
    advance(HOP * 2).await;

    let to_bob = bob.stop().await;
    let to_carol = carol.stop().await;
    assert_eq!((to_bob.packets, to_carol.packets), (50, 50), "frames at 0..=980 ms, then 1000..");
    assert_eq!(to_bob.packets + to_carol.packets, sent.packets);
    let (before, after) = (&to_bob.streams[0], &to_carol.streams[0]);
    assert_eq!(after.ssrc, before.ssrc, "one stream");
    assert_eq!((after.expected, after.received), (50, 50));
    assert_eq!((before.talkspurts, after.talkspurts), (1, 0), "no new talkspurt at the move");
    assert_eq!(to_carol.sources, [addr(ALICE)]);
    alice.stop().await;
}
