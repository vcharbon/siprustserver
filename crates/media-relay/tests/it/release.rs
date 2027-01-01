//! A release unbinds the session's ports before it answers, a repeat says
//! nothing was held, and the next session's media crosses on pairs never
//! used.

use std::time::Duration;

use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay_core::{Release, SessionId, Side};
use sip_net::BindUdpOpts;

use crate::keyring::{on_both, Media};
use crate::scene::{recorded, Scene, ALICE, BOB, FIRST_PORT, HOP, PAIRS, SESSION};

on_both!(a_release_frees_the_ports_for_the_next_session);

async fn a_release_frees_the_ports_for_the_next_session(media: Media) {
    let scene = Scene::of(media, "relay-release");
    let alice = scene.player("alice", ALICE).await;
    let bob = scene.player("bob", BOB).await;
    let (a, b) = scene.call(SESSION).await;
    assert_eq!((a.rtp, b.rtp), (FIRST_PORT, FIRST_PORT + 2));

    alice.say(reference_clip(ClipName::Ringback)[..1600].to_vec(), scene.at(a.rtp)).await.unwrap();
    scene.h.advance(HOP * 2).await;
    assert!(matches!(scene.relay.release(SESSION).await.unwrap(), Release::Released(_)));
    assert_eq!(scene.relay.release(SESSION).await.unwrap(), Release::NotHeld);
    let status = scene.relay.status().await.unwrap();
    assert_eq!((status.counters.sessions, status.counters.free_pairs), (0, usize::from(PAIRS)));

    let net = recorded(&scene.h);
    for port in [a.rtp, a.rtcp, b.rtp, b.rtcp] {
        let rebind = net.bind_udp(BindUdpOpts::new(scene.at(port), 8)).await;
        assert!(rebind.is_ok(), "port {port} is free on the network after the release");
    }

    let next = SessionId(2);
    let (a2, b2) = scene.call(next).await;
    let never_used = (FIRST_PORT + 4, FIRST_PORT + 6);
    assert_eq!((a2.rtp, b2.rtp), never_used, "never-used pairs go before the released ones");
    let before = bob.heard().packets;
    alice.say(reference_clip(ClipName::Alice), scene.at(a2.rtp)).await.unwrap();
    scene.h.advance(HOP * 2).await;
    let bob_heard = bob.stop().await;
    let new_pcm = &bob_heard.pcm[usize::try_from(before).unwrap() * 160..];
    let verdict = classify(new_pcm, &ClassifyOptions::default());
    assert_eq!(verdict.matched, Some(ClipName::Alice), "the next session's media crosses");
    let side_a = *scene.relay.query(next).await.unwrap().unwrap().side(Side::A).unwrap();
    assert_eq!(side_a.counters.received.packets, 100, "the next session counts from zero");

    alice.stop().await;
    scene.relay.release(next).await.unwrap();
    scene.h.advance(Duration::from_millis(1)).await;
    let report = scene.finish().await;
    assert!(report.audit.is_ok(), "layer audit: {:?}", report.audit);
}
