//! Calls on a relay that ends SRTP: each side secured as its route states, the
//! parties' media protected at the relay's ports ([`Door`]), what each hears
//! judged, across a renewal too; and every key of them looked for in all that
//! the node and the relay say.

use std::fmt::Write;
use std::time::Duration;

use b2bua::anchor::{AnchorCommand, AnchorPort, AnchorSideId, Answer, MediaSecurity};
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use media_harness::player::{ListenConfig, Player, PlayerConfig};
use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use media_relay_core::Side;
use scenario_harness::callflow;
use srtp::{sdes, Suite};
use std::sync::Arc;

use crate::door::Door;
use crate::rekeyed::Says;
use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER, SIDE_A, SIDE_B};
use crate::sealed_keys::{encoded, Canary};
use crate::secured::{
    every_suite, key, line, secured_callee, secured_caller, securing, GCM_128, GCM_256, SHA1_80,
};

const BOTH_WAYS: (Option<ClipName>, Option<ClipName>) =
    (Some(ClipName::Bob), Some(ClipName::Alice));

/// An anchored scene routing every call to bob, its sides secured as
/// `security` states, on a relay that ends SRTP behind a door.
async fn secured(name: &str, security: MediaSecurity) -> (Anchored, Door) {
    let door = Door::new();
    let build = |bob_port| {
        let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
            let mut route = route_to("127.0.0.1", bob_port);
            route.features.media_security = Some(security.clone());
            NewCallResponse::Route(route)
        });
        B2buaSut::builder(Arc::new(decision.build())).keep_terminated_calls()
    };
    let port = |anchor: media_anchor::RelayAnchor| door.telling(anchor.securing());
    let anchored = Anchored::on_network(name, 8, |net| door.on(net), port, build).await;
    (anchored, door)
}

#[tokio::test(start_paused = true)]
async fn the_parties_of_a_call_hear_each_other_whichever_side_is_secured() {
    let both = MediaSecurity { caller: every_suite(), callee: every_suite() };
    for (row, security, hers, his) in [
        ("caller-gcm-256", secured_caller(), Some(GCM_256), None),
        ("caller-gcm-128", secured_caller(), Some(GCM_128), None),
        ("caller-sha1-80", secured_caller(), Some(SHA1_80), None),
        ("callee", secured_callee(), None, Some(GCM_256)),
        ("both", both, Some(SHA1_80), Some(GCM_256)),
    ] {
        let (anchored, door) = secured(&format!("securing-{row}"), security).await;
        let scene = &anchored.scene;
        let described = |sdp: &str, suite: Option<&str>, first| match suite {
            Some(suite) => securing(sdp, &[line(1, suite, &key(suite, first))]),
            None => sdp.to_owned(),
        };
        let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
            .offer(&described(OFFER, hers, 0x10))
            .answer(&described(ANSWER, his, 0x40))
            .establish()
            .await;
        let alice = anchored.player("alice-media", ALICE_MEDIA).await;
        let bob = anchored.player("bob-media", BOB_MEDIA).await;
        assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS, "{row}");
        let report = anchored.relay.query(anchored.session()).await.unwrap().unwrap();
        for side in [Side::A, Side::B] {
            let counters = report.side(side).unwrap().counters;
            assert_eq!(counters.dropped_not_authentic + counters.dropped_replayed, 0, "{row}");
        }
        assert_eq!(door.unopened(), 0, "{row}");
        alice.stop().await;
        bob.stop().await;
        scene.hangup(&mut dialog).await;
        anchored.finish().await;
    }
}

/// The longest time between two packets heard, at `instants`.
fn longest_gap(instants: &[Duration]) -> Duration {
    instants.windows(2).map(|two| two[1] - two[0]).max().unwrap_or_default()
}

/// When each packet `player` heard came, by its tape.
fn heard_at(player: &Player) -> Vec<Duration> {
    player.take_tape().packets.iter().map(|packet| packet.at).collect()
}

/// Alice moves while both speak: her side is renewed as she is answered, and
/// stated anew under the key she had. Neither hears a silence of more than half
/// a second, of which the fabric's hops make most.
#[tokio::test(start_paused = true)]
async fn a_renewal_costs_either_party_no_more_than_half_a_second() {
    let (anchored, door) = secured("securing-renewed", secured_caller()).await;
    let scene = &anchored.scene;
    let hers = key(GCM_256, 0x10);
    let first = Says::plain(0).under(&hers).sdp(false);
    let mut alices = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(&first)
        .answer(ANSWER)
        .establish()
        .await;
    let moved_to = "192.0.2.10:49180";
    let origin = Some(tokio::time::Instant::now());
    let taping = |addr: &str| {
        let listen = ListenConfig { tape: true, ..ListenConfig::default() };
        PlayerConfig { listen, origin, ..PlayerConfig::for_address(addr.parse().unwrap()) }
    };
    let player = |name: &'static str, addr: &'static str| {
        anchored.player_with_rtcp(name, addr, taping(addr))
    };
    let alice = player("alice-media", ALICE_MEDIA).await;
    let alice_moved = player("alice-moved", moved_to).await;
    let bob = player("bob-media", BOB_MEDIA).await;
    let whole = |clip| reference_clip(clip).repeat(2);
    let bob_plays = bob.say(whole(ClipName::Bob), anchored.at(SIDE_B));
    let alice_plays = alice.say(whole(ClipName::Alice), anchored.at(SIDE_A));
    scene.h.advance(Duration::from_secs(1)).await;

    let offer = Says::plain(1).at(49180).under(&hers).sdp(false);
    let mut reinvite = alices.reinvite(Some(&offer)).await;
    let mut asked = scene.bob.receive("INVITE").await;
    asked.respond(200, "OK").with_sdp(&Says::plain(1).sdp(true)).await;
    reinvite.expect(200).await;
    alice.withhold(true);
    let moved_plays = alice_moved.say(whole(ClipName::Alice), anchored.at(SIDE_A));
    alices.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(Duration::from_secs(5)).await;
    for plays in [bob_plays, alice_plays, moved_plays] {
        plays.await.unwrap();
    }
    scene.h.advance(HOP * 2).await;
    assert_eq!(door.granted().len(), 2 * Suite::ALL.len(), "one renewal");

    let bob_heard = heard_at(&bob);
    let mut alice_heard = heard_at(&alice);
    assert!(alice_heard.len() > 20, "alice heard bob before");
    alice_heard.extend(heard_at(&alice_moved));
    assert!(bob_heard.len() > 150 && alice_heard.len() > 150, "and both after");
    let half = Duration::from_millis(500);
    let gaps = [longest_gap(&bob_heard), longest_gap(&alice_heard)];
    assert!(gaps.iter().all(|gap| *gap <= half), "{gaps:?}");
    let said = |player: &Player| classify(&player.heard().pcm, &ClassifyOptions::default()).matched;
    assert_eq!((said(&alice_moved), said(&bob)), (Some(ClipName::Bob), Some(ClipName::Alice)));
    for player in [alice, alice_moved, bob] {
        player.stop().await;
    }
    scene.hangup(&mut alices).await;
    anchored.finish().await;
}

/// The keys of the parties and every one the relay granted, before and after a
/// renewal, in each form a leak could take: each is on the wire of its own
/// party, and nowhere else.
#[tokio::test(start_paused = true)]
async fn no_key_of_a_call_is_in_anything_the_node_or_the_relay_says() {
    let (_guard, log) = observe_testkit::test_buffer();
    let both = MediaSecurity { caller: every_suite(), callee: every_suite() };
    let (anchored, door) = secured("securing-keys-nowhere", both).await;
    let scene = &anchored.scene;
    let (hers, his) = (key(GCM_256, 0x10), key(GCM_256, 0x40));
    let first_offer = Says::plain(0).under(&hers).sdp(false).into_bytes();
    let first_answer = Says::plain(0).under(&his).sdp(true).into_bytes();
    let invite = scene.alice.invite(&scene.bob).with_sdp(&Says::plain(0).under(&hers).sdp(false));
    let mut call = invite.through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let mut to_bob = vec![uas.request().image().to_vec()];
    uas.respond(200, "OK").with_sdp(&Says::plain(0).under(&his).sdp(true)).await;
    let mut to_alice = vec![call.expect(200).await.image().to_vec()];
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, BOTH_WAYS);
    let before = door.granted().len();
    let moved = Says::plain(1).at(49180).under(&hers).sdp(false);
    let mut reinvite = dialog.reinvite(Some(&moved)).await;
    let mut asked = scene.bob.receive("INVITE").await;
    to_bob.push(asked.request().image().to_vec());
    asked.respond(200, "OK").with_sdp(&Says::plain(1).under(&his).sdp(true)).await;
    to_alice.push(reinvite.expect(200).await.image().to_vec());
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;

    let commands = anchored.commands();
    let first_far = commands.iter().find(
        |command| matches!(command, AnchorCommand::Far(far) if far.side == AnchorSideId::Caller),
    );
    let refused = anchored.anchor.send(first_far.expect("alice was stated")).await;
    assert!(matches!(refused, Ok(Answer::Refused(_))), "under a key she no longer has");
    let mut said = format!("{refused:?}");
    let session = anchored.session();
    write!(said, "{:?}", anchored.relay.query(session).await).unwrap();
    write!(said, "{:?}", anchored.relay.names().await).unwrap();
    write!(said, "{:?} {:?}", anchored.relay, anchored.anchor).unwrap();
    let call_ref = call::derive_call_ref("w0", dialog.call_id(), dialog.local_tag());
    let standing = scene.b2bua.live_call(&call_ref).expect("the call stands");
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    settle_until(|| !scene.b2bua.cdr_records().is_empty()).await;
    write!(said, "{:?}", anchored.relay.status().await).unwrap();
    write!(said, "{:?} {:?}", anchored.openings(), anchored.commands()).unwrap();
    write!(said, "{}", scene.b2bua.metrics().prometheus_text()).unwrap();
    write!(said, "{:?} {:?}", scene.b2bua.cdr_records(), scene.b2bua.relay_counts()).unwrap();

    let granted = door.granted();
    assert_eq!((before, granted.len()), (2 * Suite::ALL.len(), 3 * Suite::ALL.len()));
    write!(said, "{granted:?}").unwrap();
    let ended = scene.b2bua.terminated_calls();
    write!(said, "{standing:?}{ended:?}").unwrap();
    let mut places = vec![("the log and the trace", log.lines().join("\n").into_bytes())];
    places.push(("what the node and the relay print", said.into_bytes()));
    places.extend([&standing].into_iter().chain(&ended).map(|call| ("the record", encoded(call))));
    let canary = |key: &srtp::MasterKey| Canary::stated(key.suite(), sdes::write(key).as_str());
    let suite = Suite::from_name(GCM_256).unwrap();
    let of_parties = [Canary::stated(suite, &hers), Canary::stated(suite, &his)];
    let of_relay: Vec<Canary> = granted.iter().map(|key| canary(key)).collect();
    for key in of_parties.iter().chain(&of_relay) {
        for (place, text) in &places {
            key.is_absent(place, text);
        }
    }
    let given: Vec<u8> = to_alice.concat().into_iter().chain(to_bob.concat()).collect();
    for (key, offered) in of_parties.iter().zip([&first_offer, &first_answer]) {
        assert!(key.is_stated_in(offered), "where it is, it is seen");
        key.is_absent("a message given to either", &given);
    }
    let (of_alice, rest) = of_relay.split_at(Suite::ALL.len());
    let (of_bob, renewed) = rest.split_at(Suite::ALL.len());
    for (keys, others) in [(of_alice, &to_bob), (of_bob, &to_alice), (renewed, &to_bob)] {
        for key in keys {
            key.is_absent("a message given to the other", &others.concat());
        }
    }
    for (keys, own) in [(of_alice, &to_alice[0]), (of_bob, &to_bob[0]), (renewed, &to_alice[1])] {
        assert!(keys.iter().any(|key| key.is_stated_in(own)), "its party is given one");
    }
    anchored.finish_refusing(1).await;
}
