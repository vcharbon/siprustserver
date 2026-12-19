//! A hold on an anchored call at the held party's own address (RFC 3264
//! §8.4): alice's `sendonly` re-offer, answered `recvonly`, then her
//! `sendrecv` resume. The relay is told each side's direction once the
//! answer crosses, with the address the side holds, its RTCP on the port
//! above, and the B2BUA's notice address.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, Direction, Far,
    NoticeAddress, Open, Probe, Unreachable,
};
use b2bua_harness::B2buaSut;
use media_anchor::RelayAnchor;
use media_harness::ClipName;
use scenario_harness::{callflow, Dialog, WaiverScope};

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER};

/// Alice's re-offer holding the call: her session's next version, sending
/// only, at her own address.
pub const HOLD: &str = "v=0\r\no=alice 2890844526 2890844527 IN IP4 192.0.2.10\r\ns=-\r\n\
                    c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\na=sendonly\r\n";
/// Bob's answer to [`HOLD`]: receiving only.
pub const HELD: &str = "v=0\r\no=bob 2808844564 2808844565 IN IP4 198.51.100.20\r\ns=-\r\n\
                    c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\na=recvonly\r\n";
/// Alice's re-offer resuming the call.
pub const RESUME: &str = "v=0\r\no=alice 2890844526 2890844528 IN IP4 192.0.2.10\r\ns=-\r\n\
                      c=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\na=sendrecv\r\n";
/// Bob's answer to [`RESUME`]: sending and receiving.
pub const RESUMED: &str = "v=0\r\no=bob 2808844564 2808844566 IN IP4 198.51.100.20\r\ns=-\r\n\
                       c=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";

/// The relay's port, keeping every far address the B2BUA sent it.
struct Recording {
    anchor: RelayAnchor,
    told: Arc<Mutex<Vec<Far>>>,
}

#[async_trait]
impl AnchorPort for Recording {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.anchor.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        if let AnchorCommand::Far(far) = command {
            self.told.lock().unwrap().push(far.clone());
        }
        self.anchor.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }
}

#[tokio::test(start_paused = true)]
async fn a_hold_and_its_resume_tell_the_relay_each_sides_direction() {
    let told = Arc::new(Mutex::new(Vec::new()));
    let recorded = told.clone();
    let port = move |anchor| Arc::new(Recording { anchor, told: recorded }) as Arc<dyn AnchorPort>;
    let route = |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port);
    let anchored = Anchored::through("anchored-hold-direction", 8, port, route).await;
    let scene = &anchored.scene;
    let notices = Some(NoticeAddress::new(scene.b2bua.addr.to_string()));
    let far = |side, at: &str, direction| {
        let rtp: SocketAddr = at.parse().unwrap();
        let rtcp = Some(SocketAddr::new(rtp.ip(), rtp.port() + 1));
        let session = told.lock().unwrap()[0].session.clone();
        Far { notices: notices.clone(), ..Far::new(session, side, rtp, rtcp, direction) }
    };
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    let opened = vec![
        far(AnchorSideId::Caller, ALICE_MEDIA, Direction::SendRecv),
        far(AnchorSideId::Callee, BOB_MEDIA, Direction::SendRecv),
    ];
    assert_eq!(*told.lock().unwrap(), opened, "the call's opening");

    reoffer(&anchored, &mut dialog, HOLD, HELD).await;
    let held = [
        far(AnchorSideId::Caller, ALICE_MEDIA, Direction::SendOnly),
        far(AnchorSideId::Callee, BOB_MEDIA, Direction::RecvOnly),
    ];
    assert_eq!(told.lock().unwrap()[2..], held, "the hold, once answered");

    reoffer(&anchored, &mut dialog, RESUME, RESUMED).await;
    assert_eq!(told.lock().unwrap()[4..], opened[..], "the resume, once answered");
    assert_eq!(told.lock().unwrap().len(), 6);

    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// A hold that outlives the relay's inactivity time (30 s): what alice sends
/// reaches bob and nothing reaches her while she holds, the relay raises
/// its inactivity notice and keeps the session (a call ends on proof that
/// its session is gone, never on silence), and her resume carries both ways
/// again.
#[tokio::test(start_paused = true)]
async fn a_long_hold_outlives_the_relays_inactivity_and_its_resume_carries_both_ways() {
    let quiet = |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(|c| c.keepalive_interval_sec = 3_600)
    };
    let anchored = Anchored::with("anchored-long-hold", 8, quiet).await;
    let scene = &anchored.scene;
    let why = "bob keeps sending while held, which the relay withholds from alice";
    scene.h.waive(WaiverScope::rule("media-direction", why).on_party("bob-media"));
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    let both = (Some(ClipName::Bob), Some(ClipName::Alice));
    assert_eq!(anchored.exchange(&alice, &bob).await, both, "answered");

    reoffer(&anchored, &mut dialog, HOLD, HELD).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, (None, Some(ClipName::Alice)), "held");
    scene.h.advance(Duration::from_secs(31)).await;
    assert_eq!(anchored.sessions().await, 1, "the session outlives its inactivity");

    reoffer(&anchored, &mut dialog, RESUME, RESUMED).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, both, "resumed");
    alice.stop().await;
    bob.stop().await;
    scene.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// Alice's re-INVITE offering `offer`, bob's 200 answering `answer`, and the
/// ACK, each across the B2BUA.
pub async fn reoffer(anchored: &Anchored, dialog: &mut Dialog, offer: &str, answer: &str) {
    let scene = &anchored.scene;
    let mut reinvite = dialog.reinvite(Some(offer)).await;
    let mut uas = scene.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(answer).await;
    reinvite.expect(200).await;
    dialog.ack(None).await;
    scene.bob.receive("ACK").await;
    scene.h.advance(HOP).await;
}
