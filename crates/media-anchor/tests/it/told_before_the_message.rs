//! The relay knows a party's address before the message that lets the other
//! party send leaves the B2BUA: whoever sends a description must be ready for
//! media as it goes (RFC 3264 §5.1, §6.1), so the first packet of a party that
//! speaks as soon as she is answered has where to go.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::turn_probe::{Hold, TurnMark, TurnProbe, TurnProbes};
use b2bua_harness::B2buaSut;
use media_relay_core::Side;
use tokio::sync::Semaphore;

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER};

/// Holds each message a turn sends until the test lets it leave.
struct Gate {
    shut: AtomicBool,
    held: Semaphore,
    leaves: Arc<Semaphore>,
}

impl Gate {
    fn new() -> Self {
        let none = || Semaphore::new(0);
        Self { shut: AtomicBool::new(true), held: none(), leaves: Arc::new(none()) }
    }

    /// Wait until a message is held.
    async fn holds_one(&self) {
        let held = tokio::time::timeout(HOP * 10, self.held.acquire()).await;
        held.expect("a message is about to leave").expect("the gate stands").forget();
    }

    fn let_one_leave(&self) {
        self.leaves.add_permits(1);
    }

    fn open(&self) {
        self.shut.store(false, Ordering::SeqCst);
        self.let_one_leave();
    }
}

impl TurnProbe for Gate {
    fn reached(&self, _: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn send_step(&self, _: &str, _: &str) -> Option<Hold> {
        if !self.shut.load(Ordering::SeqCst) {
            return None;
        }
        self.held.add_permits(1);
        let leaves = self.leaves.clone();
        Some(Box::pin(async move { leaves.acquire().await.expect("the gate stands").forget() }))
    }
}

#[tokio::test(start_paused = true)]
async fn the_relay_is_told_a_party_s_address_before_its_description_leaves() {
    let gate = Arc::new(Gate::new());
    let probes = TurnProbes::new(gate.clone());
    let anchored = Anchored::with("anchored-told-before", 8, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).turn_probe(probes)
    })
    .await;
    let scene = &anchored.scene;
    let told = Duration::from_millis(1);

    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    gate.holds_one().await;
    scene.h.advance(told).await;
    let alice = anchored.stated(Side::A).await;
    gate.let_one_leave();
    let mut uas = scene.bob.receive("INVITE").await;

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    gate.holds_one().await;
    scene.h.advance(told).await;
    let bob = anchored.stated(Side::B).await;
    gate.open();
    call.expect(200).await;
    let mut dialog = call.ack().await;
    scene.bob.receive("ACK").await;
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;

    assert_eq!(
        (alice, bob),
        (Some(ALICE_MEDIA.parse().unwrap()), Some(BOB_MEDIA.parse().unwrap())),
        "alice as the INVITE is about to leave, bob as the 200 is"
    );
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}
