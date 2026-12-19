//! The anchor's slot in the call record is the core's, not a service's: the
//! services' ext cap does not count it, and a service named after it, its
//! definition built by hand, neither takes nor clears it when it is seeded.
//! An anchored call under either still states each party's address to the
//! relay and releases its session at its end.

use b2bua::anchor::ANCHOR_EXT;
use b2bua::rules::{RuleCall, RuleDefinition, ServiceDef, ServiceSeed};
use b2bua_harness::{callflow, B2buaSut, B2buaSutBuilder};
use call::StateLabel;
use media_relay_core::Side;

use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, HOP, OFFER};

/// An ext value of one byte: a basic call writes no service slice.
const EXT_CAP_BELOW_THE_GRANT: u64 = 1;

/// Alice calls bob through `anchored`, the relay hears each of them at the
/// address their description stated, and alice hangs up: the session is
/// released.
async fn anchored_call_completes(anchored: &Anchored) {
    let scene = &anchored.scene;
    let mut dialog = callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
        .offer(OFFER)
        .answer(ANSWER)
        .establish()
        .await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.stated(Side::A).await, Some(ALICE_MEDIA.parse().unwrap()));
    assert_eq!(anchored.stated(Side::B).await, Some(BOB_MEDIA.parse().unwrap()));
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    assert_eq!(anchored.sessions().await, 0, "the call's end released the session");
}

#[tokio::test(start_paused = true)]
async fn an_ext_cap_below_the_grants_size_leaves_the_anchored_call_whole() {
    let anchored = Anchored::with("anchored-ext-cap", 8, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port)
            .tune(|c| c.caps.ext_bytes = EXT_CAP_BELOW_THE_GRANT)
    })
    .await;
    anchored_call_completes(&anchored).await;
    anchored.finish().await;
}

fn no_rules() -> Vec<RuleDefinition> {
    Vec::new()
}

/// A seed writing its own value into the slot its id names.
fn taking(_: &RuleCall) -> Option<ServiceSeed> {
    let seed = ServiceSeed::new(StateLabel::new("seeded"));
    Some(seed.with_data(|call| call::helpers::set_call_ext(call, ANCHOR_EXT, Some("taken".into()))))
}

/// A seed clearing the slot its id names, from the worker's configuration.
fn clearing(_: &RuleCall) -> Option<ServiceSeed> {
    let seed = ServiceSeed::new(StateLabel::new("seeded"));
    Some(seed.with_configured(|_, call| {
        call::helpers::set_call_ext(call, ANCHOR_EXT, None);
        Vec::new()
    }))
}

/// A B2BUA routing to bob whose one service, named after the anchor's slot,
/// is seeded by `init`.
fn serving(init: fn(&RuleCall) -> Option<ServiceSeed>) -> impl FnOnce(u16) -> B2buaSutBuilder {
    move |bob_port| {
        let service = ServiceDef { id: ANCHOR_EXT, init, rules: no_rules };
        B2buaSut::route_all_to("127.0.0.1", bob_port).services(vec![service])
    }
}

#[tokio::test(start_paused = true)]
async fn a_service_named_after_the_anchors_slot_does_not_take_it() {
    let anchored = Anchored::with("anchored-slot-taken", 8, serving(taking)).await;
    anchored_call_completes(&anchored).await;
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_service_named_after_the_anchors_slot_does_not_clear_it() {
    let anchored = Anchored::with("anchored-slot-cleared", 8, serving(clearing)).await;
    anchored_call_completes(&anchored).await;
    anchored.finish().await;
}
