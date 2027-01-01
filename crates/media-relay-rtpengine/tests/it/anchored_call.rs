//! An anchored call through a real B2BUA whose media port is this adapter,
//! the relay a responder answering as rtpengine does: each party receives a
//! description naming the relay's port facing it at the relay's media
//! address; the relay is told each party's address when the answer crosses,
//! then each side's direction at a hold (RFC 3264 §8.4) and at its resume;
//! the BYE releases the session; nothing is owed, held or retried at the end.
//!
//! The handshake is driven by hand: the relayed descriptions are the
//! subject. The relay's control channel runs on a fabric of its own.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::AnchorPort;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use media_relay_rtpengine::{RtpenginePort, Settings};
use scenario_harness::{Dialog, Harness};
use sip_net::SignalingNetwork;
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::relay::{at, BIND, CONTROL, MEDIA};
use crate::responder::{Responder, Stated};

/// One hop of the harness's fabric.
const HOP: Duration = Duration::from_millis(100);

const OFFER: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\ns=-\r\n\
                     c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 2808844564 2808844564 IN IP4 198.51.100.20\r\ns=-\r\n\
                      c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";
const HOLD: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                    c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\na=sendonly\r\n";
const HELD: &str = "v=0\r\no=bob 2808844564 2808844565 IN IP4 198.51.100.20\r\ns=-\r\n\
                    c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\na=recvonly\r\n";
const RESUME: &str = "v=0\r\no=alice 2890844526 2890844528 IN IP4 192.0.2.10\r\ns=-\r\n\
                      c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\na=sendrecv\r\n";
const RESUMED: &str = "v=0\r\no=bob 2808844564 2808844566 IN IP4 198.51.100.20\r\ns=-\r\n\
                       c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

/// Alice's offer as bob receives it: at the relay's port facing the callee.
const OFFERED_TO_BOB: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\ns=-\r\n\
                              c=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";
/// Bob's answer as alice receives it: at the relay's port facing the caller.
const ANSWERED_TO_ALICE: &str = "v=0\r\no=bob 2808844564 2808844564 IN IP4 198.51.100.20\r\n\
                                 s=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 30002 RTP/AVP 0\r\n";

/// Each side's statement as the port writes it: the party's address, its
/// RTCP on the port above (RFC 3550 §11), and its direction.
fn statement(side: &str, rtp: &str, direction: &str) -> String {
    let (ip, port) = rtp.split_once(':').unwrap();
    let rtcp = port.parse::<u16>().unwrap() + 1;
    format!(
        "{side}: c=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0 3 4 5 6 7 8 9 10 11 12 13 \
         14 15 16 17 18\r\na=rtcp:{rtcp}\r\na={direction}\r\n"
    )
}

fn told(stated: &[Stated]) -> Vec<String> {
    stated
        .iter()
        .map(|s| {
            let from = s.sdp.find("c=").unwrap();
            format!("{}: {}", s.side, s.sdp.get(from..).unwrap())
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn an_anchored_call_held_and_resumed_states_each_side_and_releases_its_session() {
    let control: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
    let relay = Responder::start(&*control).await;
    let settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    let (port, _reader) = RtpenginePort::start(settings, &*control, 1).await.unwrap();
    let anchor: Arc<dyn AnchorPort> = port.clone();
    let h = Harness::new("rtpengine-anchored-call");
    let route = |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port).anchor(anchor);
    let scene = B2buaScene::on_harness(h, route).await;

    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let mut uas = scene.bob.receive("INVITE").await;
    let offered = String::from_utf8(uas.request().body().to_vec()).unwrap();
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    let answered = String::from_utf8(call.expect(200).await.body().to_vec()).unwrap();
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
    assert_eq!(offered, OFFERED_TO_BOB, "bob is offered the relay's port facing him");
    assert_eq!(answered, ANSWERED_TO_ALICE, "alice is answered the relay's port facing her");
    let mut expected = vec![
        statement("caller", "192.0.2.10:49170", "sendrecv"),
        statement("callee", "198.51.100.20:5004", "sendrecv"),
    ];
    expected.sort();
    let mut opened = told(&relay.stated());
    opened.sort();
    assert_eq!(opened, expected, "both sides stated once the answer crossed");

    reoffer(&scene, &mut dialog, HOLD, HELD).await;
    let mut held = told(&relay.stated()[2..]);
    held.sort();
    assert_eq!(
        held,
        [
            statement("callee", "198.51.100.20:5004", "recvonly"),
            statement("caller", "192.0.2.10:49170", "sendonly"),
        ],
        "the hold, once answered"
    );
    reoffer(&scene, &mut dialog, RESUME, RESUMED).await;
    let mut resumed = told(&relay.stated()[4..]);
    resumed.sort();
    assert_eq!(resumed, expected, "the resume, once answered");

    scene.hangup(&mut dialog).await;
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    assert_eq!(relay.held(), 0, "the BYE released the session");
    let sent =
        ["offer", "answer", "answer", "answer", "answer", "answer", "answer", "answer", "delete"];
    assert_eq!(relay.applied(), sent, "the opening's two, two a description agreed, one release");
    let probe = port.probe().await.unwrap();
    assert!(probe.held.is_empty());
    assert_eq!((probe.granted, probe.released), (1, 1));
    let backlog = scene.b2bua.relay_backlog().unwrap();
    assert_eq!((backlog.waiting, backlog.in_flight, backlog.late_opens), (0, 0, 0));
    let counts = scene.b2bua.relay_counts().unwrap();
    assert_eq!(
        (counts.releases_given_up, counts.statements_given_up, counts.failed_sends),
        (0, 0, 0)
    );
    let ours = port.counters();
    assert_eq!((ours.retransmits, ours.orphans, ours.refused, ours.unreadable), (0, 0, 0, 0));
    assert_eq!((port.pending(), port.retries()), (0, 0));
    scene.finish().await;
}

/// Alice's re-INVITE offering `offer`, bob's 200 answering `answer`, and the
/// ACK, each across the B2BUA.
async fn reoffer(scene: &B2buaScene, dialog: &mut Dialog, offer: &str, answer: &str) {
    let mut reinvite = dialog.reinvite(Some(offer)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(answer).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
}
