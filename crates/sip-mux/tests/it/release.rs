//! What a call's release leaves cooling: a key a call released not clean
//! holds every bind claiming it back until the hold passed, whatever a clean
//! release of a call's keys did meanwhile, and the leg the system dials late
//! on it reaches no call. The one-key release ends a cooling when clean.

use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use sip_mux::{CallRouting, Correlation, RELEASE_HOLD};
use sip_net::{BindErrorReason, BindUdpOpts, SignalingNetwork};

use crate::wire::{answer_and_hang_up, call_id, called, callers, invite_to_called, recv, Scene};

const KEY: &str = "5550881";
const FURTHER: &str = "5550882";
const TO: &str = "5550100";

/// A call claiming `key` on the called socket is refused `HeldBack` and
/// holds nothing.
async fn held_back(scene: &Scene, key: &str) {
    let net = scene.core.network(CallRouting::new(key).leg(called(), "dave"));
    let refused = net.bind_udp(BindUdpOpts::new(called(), 16)).await.err().map(|e| e.reason);
    assert_eq!(refused, Some(BindErrorReason::HeldBack), "a bind on {key}");
    assert_eq!(scene.core.registry_size(), 0, "a held-back call holds no key");
}

/// The leg the system dials late on `key` reaches no call: an
/// `unknown_token` orphan.
async fn late_leg_reaches_no_call(scene: &Scene, key: &str) {
    let before = scene.core.stats().orphan_unknown_token.load(Relaxed);
    scene.sut_send(&invite_to_called(key, TO, "late@192.0.2.1", ""), called()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(scene.core.stats().orphan_unknown_token.load(Relaxed), before + 1);
}

/// A call binds `routing`'s keys on the called socket, takes the leg the
/// system dials on `dialled`, answers and ends it, and releases clean.
async fn takes_a_leg(scene: &Scene, routing: CallRouting, dialled: &str) {
    let net = scene.core.network(routing.leg(called(), "dave"));
    let dave = net.bind_udp(BindUdpOpts::new(called(), 16)).await.expect("the keys are free");
    let leg = invite_to_called(dialled, TO, "next@192.0.2.1", "");
    scene.sut_send(&leg, called()).await;
    assert_eq!(call_id(&recv(dave.as_ref()).await), call_id(&leg));
    answer_and_hang_up(scene, dave.as_ref(), &leg).await;
    net.release_keys(true);
    drop((dave, net));
    assert_eq!(scene.core.registry_size(), 0);
}

/// What follows a not-clean release of [`KEY`]: a bind claiming it is held
/// back, the late leg on it reaches no call, and once the hold passed a call
/// binds it and takes its leg.
async fn cools_until_the_hold_passed(scene: &Scene) {
    held_back(scene, KEY).await;
    late_leg_reaches_no_call(scene, KEY).await;
    tokio::time::sleep(RELEASE_HOLD).await;
    takes_a_leg(scene, CallRouting::new(KEY), KEY).await;
}

/// Two calls hold one number at once, each on its own socket. The one on the
/// called socket ends not clean, its leg never taken, and releases its keys
/// so; the other then ends clean. The number still cools.
#[tokio::test(start_paused = true)]
async fn a_clean_release_on_another_socket_leaves_a_cooling_whole() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let failed = scene.core.network(CallRouting::new(KEY).leg(called(), "bob"));
    let bob = failed.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let ended = scene.core.network(CallRouting::new(KEY).leg(callers(), "carol"));
    let carol = ended.bind_udp(BindUdpOpts::new(callers(), 16)).await.expect("its own socket");
    failed.release_keys(false);
    drop((bob, failed));
    ended.release_keys(true);
    drop((carol, ended));
    cools_until_the_hold_passed(&scene).await;
}

/// A call that ended not clean releases its number so; a call on the same
/// number that never bound then releases clean. The number still cools.
#[tokio::test(start_paused = true)]
async fn a_clean_release_of_a_call_that_never_bound_leaves_a_cooling_whole() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let failed = scene.core.network(CallRouting::new(KEY).leg(called(), "bob"));
    let bob = failed.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    failed.release_keys(false);
    drop((bob, failed));
    let unbound = scene.core.network(CallRouting::new(KEY).leg(called(), "bob"));
    unbound.release_keys(true);
    cools_until_the_hold_passed(&scene).await;
}

/// A call releases its number not clean, then clean: the number still cools.
#[tokio::test(start_paused = true)]
async fn a_call_released_not_clean_then_clean_keeps_its_cooling() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let failed = scene.core.network(CallRouting::new(KEY).leg(called(), "bob"));
    let bob = failed.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    failed.release_keys(false);
    failed.release_keys(true);
    drop((bob, failed));
    cools_until_the_hold_passed(&scene).await;
}

/// A call granted its keys on the called socket and refused them on the
/// callers socket, where another call holds its number, releases not clean:
/// its number and its further key cool though one bind was refused, the late
/// leg on its number reaches no call, and once the hold passed a call binds
/// both and takes its leg on the further key.
#[tokio::test(start_paused = true)]
async fn a_call_granted_on_one_socket_and_refused_on_another_cools_its_keys() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let holder = scene.core.network(CallRouting::new(KEY).leg(callers(), "carol"));
    let carol = holder.bind_udp(BindUdpOpts::new(callers(), 16)).await.unwrap();
    let both = || CallRouting::new(KEY).key(FURTHER);
    let failed = scene.core.network(both().leg(called(), "bob").leg(callers(), "bob"));
    let bob = failed.bind_udp(BindUdpOpts::new(called(), 16)).await.expect("granted there");
    let refused = failed.bind_udp(BindUdpOpts::new(callers(), 16)).await.err().map(|e| e.reason);
    assert_eq!(refused, Some(BindErrorReason::AlreadyBound));
    failed.release_keys(false);
    drop((bob, failed));
    holder.release_keys(true);
    drop((carol, holder));

    held_back(&scene, KEY).await;
    held_back(&scene, FURTHER).await;
    late_leg_reaches_no_call(&scene, KEY).await;
    tokio::time::sleep(RELEASE_HOLD).await;
    takes_a_leg(&scene, both(), FURTHER).await;
}

/// A call released not clean holds each of its keys back to the
/// millisecond: a bind claiming its number or its further key 1 ms before
/// the hold's end is held back, and 1 ms after it a call binds both and takes
/// its leg on the further key.
#[tokio::test(start_paused = true)]
async fn a_not_clean_release_holds_its_keys_back_to_the_millisecond() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let both = || CallRouting::new(KEY).key(FURTHER);
    let failed = scene.core.network(both().leg(called(), "bob"));
    let bob = failed.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    failed.release_keys(false);
    drop((bob, failed));

    tokio::time::sleep(RELEASE_HOLD - Duration::from_millis(1)).await;
    held_back(&scene, KEY).await;
    held_back(&scene, FURTHER).await;
    tokio::time::sleep(Duration::from_millis(2)).await;
    takes_a_leg(&scene, both(), FURTHER).await;
}

/// The one-key release, as the load generator calls it for the one call
/// holding the key: released not clean, the key cools; released clean after,
/// the cooling ends and a call binds the key and takes its leg at once.
#[tokio::test(start_paused = true)]
async fn a_clean_one_key_release_ends_its_cooling() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    scene.core.release_key(KEY, false);
    held_back(&scene, KEY).await;
    scene.core.release_key(KEY, true);
    takes_a_leg(&scene, CallRouting::new(KEY), KEY).await;
}
