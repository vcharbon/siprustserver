//! Two players bound as pairs talk to each other on the simulated fabric:
//! each hears the other's clip, judged by `media-harness`'s classifier, an
//! event, the other's reports with its CNAME, and its BYE at the end.

use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use rtp_player::{HeardEvent, Player, PlayerConfig, PlayerError, Script, ToneEvent, Verb};
use sip_net::{BindUdpOpts, SignalingNetwork};

use crate::scene::{addr, advance, fabric, ms, paired, ALICE, BOB, HOP};

#[tokio::test(start_paused = true)]
async fn two_players_hear_each_others_clip_event_reports_and_goodbye() {
    let net = fabric();
    let alice = paired(&net, ALICE, "alice@192.0.2.10").await;
    let bob = paired(&net, BOB, "bob@198.51.100.20").await;

    let alice_plays = alice.say(reference_clip(ClipName::Alice), addr(BOB));
    let bob_plays = bob.say(reference_clip(ClipName::Bob), addr(ALICE));
    advance(ms(2000)).await;
    let (alice_sent, bob_sent) = (alice_plays.await.unwrap(), bob_plays.await.unwrap());
    assert_eq!((alice_sent.packets, alice_sent.refused), (100, 0), "2 s of 20 ms frames");
    assert_eq!(alice.local_addr(), addr(ALICE));
    advance(HOP * 2).await;

    let opts = ClassifyOptions::default();
    let bob_heard = bob.heard();
    let alice_heard = alice.heard();
    assert_eq!(classify(&bob_heard.pcm, &opts).matched, Some(ClipName::Alice), "bob hears alice");
    assert_eq!(classify(&alice_heard.pcm, &opts).matched, Some(ClipName::Bob), "alice hears bob");
    assert_eq!((bob_heard.packets, bob_heard.bytes), (alice_sent.packets, alice_sent.bytes));
    assert_eq!((alice_heard.packets, alice_heard.bytes), (bob_sent.packets, bob_sent.bytes));
    assert_eq!(bob_heard.sources, [addr(ALICE)]);

    let [from_alice] = &bob_heard.streams[..] else { panic!("{:?}", bob_heard.streams) };
    assert_eq!(from_alice.cname.as_deref(), Some("alice@192.0.2.10"));
    assert_eq!((from_alice.expected, from_alice.received, from_alice.talkspurts), (100, 100, 1));
    assert_eq!(bob_heard.rtcp.sender_reports, 2, "at 1 s and at 2 s");
    assert_eq!(bob_heard.rtcp.sources, ["192.0.2.10:49171".parse().unwrap()], "the port above");

    let tone = ToneEvent::new(5, ms(100), 10).unwrap();
    alice.play(Script::new().then(Verb::Event(tone)), addr(BOB)).await.unwrap();
    advance(HOP).await;
    let five = HeardEvent {
        ssrc: from_alice.ssrc,
        event: 5,
        volume: 10,
        at: bob.heard_events()[0].at,
        start: bob.heard_events()[0].start,
        duration: 800,
        ended: true,
    };
    assert_eq!(bob.heard().events, [five]);
    assert_eq!(bob.heard_events(), [five]);

    alice.stop().await;
    advance(HOP).await;
    let bob_heard = bob.stop().await;
    assert!(bob_heard.streams[0].said_goodbye, "alice's BYE reached bob");
    assert_eq!(bob_heard.rtcp.goodbyes, 1);
    let alice_reports = bob_heard.streams[0].sender.unwrap();
    assert_eq!(alice_reports.packet_count, 100 + 7, "the clip and the event's packets");
}

#[tokio::test(start_paused = true)]
async fn a_player_on_one_endpoint_refuses_to_report() {
    let net = fabric();
    let endpoint = net.bind_udp(BindUdpOpts::new(addr(ALICE), 8)).await.unwrap();
    let config = PlayerConfig::for_address(addr(ALICE)).with_reports(ms(1000), "alice");
    assert!(matches!(Player::new(endpoint, config), Err(PlayerError::NoRtcpEndpoint)));
}

#[tokio::test(start_paused = true)]
async fn a_player_states_the_ssrc_of_its_last_play_a_restart_drawing_the_next() {
    let net = fabric();
    let alice = paired(&net, ALICE, "alice@192.0.2.10").await;
    let bob = paired(&net, BOB, "bob@198.51.100.20").await;
    drop(alice.say(vec![0; 160], addr(BOB)));
    let first = alice.ssrc();
    advance(ms(40)).await;
    let restarted = Script::new().then(Verb::Restart).then(Verb::Say(vec![0; 160]));
    drop(alice.play(restarted, addr(BOB)));
    let second = alice.ssrc();
    advance(ms(40) + HOP).await;
    let mut heard: Vec<u32> = bob.heard().streams.iter().map(|s| s.ssrc.get()).collect();
    heard.sort_unstable();
    let mut stated = [first, second];
    stated.sort_unstable();
    assert_ne!(first, second);
    assert_eq!(heard, stated, "the two sources bob heard are the two the player stated");
}

#[tokio::test(start_paused = true)]
async fn a_withholding_player_sends_nothing_due_meanwhile_and_its_play_counts_it() {
    let net = fabric();
    let alice = paired(&net, ALICE, "alice@192.0.2.10").await;
    let bob = paired(&net, BOB, "bob@198.51.100.20").await;
    let play = alice.say(vec![0; 160 * 10], addr(BOB));
    advance(ms(50)).await;
    alice.withhold(true);
    advance(ms(60)).await;
    alice.withhold(false);
    advance(ms(200)).await;
    let sent = play.await.unwrap();
    advance(HOP).await;
    assert_eq!((sent.packets, sent.withheld), (7, 3), "those due at 60, 80 and 100 ms");
    assert_eq!(bob.heard().packets, 7);
}
