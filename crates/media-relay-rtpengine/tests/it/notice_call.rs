//! An answered call through a real B2BUA whose media port is this adapter,
//! the relay a responder answering as rtpengine does, the worker's notice
//! inbox fed by this adapter's listener. The relay lets the call's session
//! go on its own timer and calls back: the listener's `query` finds the
//! session gone, the notice reaches the worker, and the call ends with a
//! BYE to each party (RFC 3261 §15). A callback for the session of a call
//! the relay still holds ends nothing.
//!
//! The relay's control channel runs on a fabric of its own, the listener
//! on a simulated HTTP fabric; the callback is handed to the listener as
//! the transport hands it over, from the relay host's address.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::anchor::{
    notice_channel, AnchorPort, GoneOutcome, GoneSource, NoticeAddress, NoticeSender,
};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut, NoticeSource};
use http_net_testkit::SimulatedHttpNetwork;
use media_relay_rtpengine::{NoticeListener, NoticeSettings, RtpenginePort, Settings};
use scenario_harness::{callflow, Harness};
use sip_net::SignalingNetwork;
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::notices::{callback, LISTEN, PATH, SOURCE};
use crate::relay::{at, BIND, CONTROL, MEDIA};
use crate::responder::Responder;

/// One hop of the harness's fabric.
const HOP: Duration = Duration::from_millis(100);

const OFFER: &str = "v=0\r\no=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\ns=-\r\n\
                     c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 2808844564 2808844564 IN IP4 198.51.100.20\r\ns=-\r\n\
                      c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

/// The anchored B2BUA, the relay, the port and the listener feeding the
/// worker's inbox.
struct Noticed {
    scene: B2buaScene,
    relay: Responder,
    listener: NoticeListener,
}

impl Noticed {
    async fn new(name: &str) -> Noticed {
        let control: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
        let relay = Responder::start(&*control).await;
        let settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA)
            .with_callback(at(LISTEN).ip());
        let (port, _reader) = RtpenginePort::start(settings, &*control, 1).await.unwrap();
        let anchor: Arc<dyn AnchorPort> = port.clone();
        let kept: Arc<Mutex<Option<NoticeSender>>> = Arc::default();
        let keeping = kept.clone();
        let source: NoticeSource = Arc::new(move |_: &NoticeAddress| {
            let (sender, inbox) = notice_channel(NonZeroUsize::new(16).unwrap());
            *keeping.lock().unwrap() = Some(sender);
            inbox
        });
        let route = |bob_port| {
            B2buaSut::route_all_to("127.0.0.1", bob_port).anchor(anchor).relay_notices(source)
        };
        let scene = B2buaScene::on_harness(Harness::new(name), route).await;
        let sender = kept.lock().unwrap().take().expect("the worker's inbox made");
        let http = SimulatedHttpNetwork::new();
        let notices = NoticeSettings::new(at(LISTEN), PATH, SOURCE);
        let listener = NoticeListener::start(port, notices, &http, sender).await.unwrap();
        Noticed { scene, relay, listener }
    }

    /// The relay's callback for `session`, from the relay host's address.
    fn called_back(&self, session: &str) {
        let answer = self.listener.hear(Some(SocketAddr::new(SOURCE, 40_321)), &callback(session));
        assert_eq!(answer.status, 200);
    }

    fn gone(&self, outcome: GoneOutcome) -> u64 {
        let counts = self.scene.b2bua.relay_counts().expect("the worker is given the relay");
        counts.sessions_gone.get(GoneSource::Notice, outcome)
    }
}

#[tokio::test(start_paused = true)]
async fn the_relays_callback_for_a_session_it_let_go_ends_the_call_with_a_bye_to_each_party() {
    let noticed = Noticed::new("rtpengine-notice-ends-call").await;
    let scene = &noticed.scene;
    let _dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    let session = noticed.relay.only();
    noticed.relay.lose(&session);

    noticed.called_back(&session);
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;

    let counters = noticed.listener.counters();
    assert_eq!((counters.queued, counters.confirmed), (1, 1));
    assert_eq!(noticed.gone(GoneOutcome::Ended), 1);
    noticed.scene.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_callback_for_the_session_of_a_call_the_relay_still_holds_ends_nothing() {
    let noticed = Noticed::new("rtpengine-notice-held").await;
    let scene = &noticed.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    let session = noticed.relay.only();

    noticed.called_back(&session);
    scene.h.advance(HOP).await;
    let counters = noticed.listener.counters();
    assert_eq!((counters.queued, counters.held, counters.confirmed), (1, 1, 0));
    assert!(scene.b2bua.relay_counts().unwrap().sessions_gone.rows().all(|(_, _, n)| n == 0));
    assert_eq!(noticed.relay.held(), 1, "the call and its session go on");

    scene.hangup(&mut dialog).await;
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    assert_eq!(noticed.relay.held(), 0, "the BYE released the session");
    noticed.scene.finish().await;
}
