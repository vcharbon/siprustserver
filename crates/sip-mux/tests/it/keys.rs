//! A call holding several keys, one per number it dials: legs on any of
//! them reach it, a concurrent call can take none of them, a call refused one
//! holds none, and they go with the call's slot, cooling once a call ended
//! not clean released them. Two endpoints of one call at one address, an
//! endpoint's drop leaving every other endpoint's receiver whole.

use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use sip_mux::{CallRouting, ClaimRule, Correlation};
use sip_net::{BindErrorReason, BindUdpOpts, SignalingNetwork};

use crate::wire::{
    answer_and_hang_up, call_id, called, invite_to_called, recv, silent, Scene, RECV,
};

const TO: &str = "5550100";

/// A call dialled on two numbers takes a leg on either at its one receiver;
/// a concurrent call's number stays that call's; a call claiming a number a
/// live call holds is refused and counted, and holds none of its keys; once
/// the call ended, a leg on its second number is an orphan.
#[tokio::test(start_paused = true)]
async fn a_call_holds_one_key_per_number_it_dials() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let rerouted =
        scene.core.network(CallRouting::new("5550401").key("5550402").leg(called(), "bob"));
    let bob = rerouted.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let other = scene.core.network(CallRouting::new("5550403").leg(called(), "carol"));
    let carol = other.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let taker =
        scene.core.network(CallRouting::new("5550404").key("5550402").leg(called(), "dave"));
    let refused = taker.bind_udp(BindUdpOpts::new(called(), 16)).await.err().expect("a held key");
    assert_eq!(refused.reason, BindErrorReason::AlreadyBound);
    assert_eq!(scene.core.stats().token_collision.load(Relaxed), 1);

    let to_second = invite_to_called("5550402", TO, "second@192.0.2.1", "");
    let to_other = invite_to_called("5550403", TO, "other@192.0.2.1", "");
    let to_first = invite_to_called("5550401", TO, "first@192.0.2.1", "");
    let to_refused = invite_to_called("5550404", TO, "refused@192.0.2.1", "");
    for invite in [&to_second, &to_other, &to_refused] {
        scene.sut_send(invite, called()).await;
    }
    for (receiver, invite) in [(&bob, &to_second), (&carol, &to_other)] {
        assert_eq!(call_id(&recv(receiver.as_ref()).await), call_id(invite));
        answer_and_hang_up(&scene, receiver.as_ref(), invite).await;
    }
    scene.sut_send(&to_first, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), call_id(&to_first));
    answer_and_hang_up(&scene, bob.as_ref(), &to_first).await;
    assert_eq!(
        scene.core.stats().orphan_unknown_token.load(Relaxed),
        1,
        "the refused call's own number"
    );

    drop((bob, rerouted));
    scene.sut_send(&invite_to_called("5550402", TO, "late@192.0.2.1", ""), called()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(scene.core.stats().orphan_unknown_token.load(Relaxed), 2, "the ended call's key");
    drop((carol, other));
    assert_eq!(scene.core.registry_size(), 0);
}

/// Two endpoints of one call at one address, each dialled on its own
/// number: the call's keys bring both legs to the call, its claims give each
/// leg the endpoint of its number. Dropping one endpoint leaves the other
/// reachable on its number: a key goes with the call's last receiver on the
/// socket, not its first.
#[tokio::test(start_paused = true)]
async fn two_endpoints_of_one_call_at_one_address() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let routing = CallRouting::new("5550501")
        .key("5550502")
        .claim(called(), "bob", ClaimRule::RuriUser("5550501".into()))
        .claim(called(), "carol", ClaimRule::RuriUser("5550502".into()));
    let net = scene.core.network(routing);
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let carol = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();

    let to_bob = invite_to_called("5550501", TO, "bob@192.0.2.1", "");
    scene.sut_send(&to_bob, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), call_id(&to_bob));
    answer_and_hang_up(&scene, bob.as_ref(), &to_bob).await;
    drop(bob);

    let to_carol = invite_to_called("5550502", TO, "carol@192.0.2.1", "");
    scene.sut_send(&to_carol, called()).await;
    assert_eq!(call_id(&recv(carol.as_ref()).await), call_id(&to_carol));
    answer_and_hang_up(&scene, carol.as_ref(), &to_carol).await;
    assert_eq!(scene.orphans(), 0);
    drop(carol);
    assert_eq!(scene.core.registry_size(), 0);
}

/// A further key still cooling after its call ended not ok holds the next
/// call claiming it back, and that call holds none of its keys meanwhile;
/// once the hold ended the call binds.
#[tokio::test(start_paused = true)]
async fn a_cooling_further_key_holds_its_next_call_back() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    scene.core.release_key("5550602", false);
    let routing = || CallRouting::new("5550601").key("5550602").leg(called(), "bob");
    let refused = scene.core.network(routing());
    let held = refused.bind_udp(BindUdpOpts::new(called(), 16)).await.err().expect("a cooling key");
    assert_eq!(held.reason, BindErrorReason::HeldBack);
    assert_eq!(scene.core.registry_size(), 0, "a held-back call holds no key");

    tokio::time::sleep(sip_mux::RELEASE_HOLD + Duration::from_secs(1)).await;
    let net = scene.core.network(routing());
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let to_second = invite_to_called("5550602", TO, "second@192.0.2.1", "");
    scene.sut_send(&to_second, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), call_id(&to_second));
    answer_and_hang_up(&scene, bob.as_ref(), &to_second).await;
    drop(bob);
    assert_eq!(scene.core.registry_size(), 0);
}

/// The call `routing` binds bob on, the call `taker` claiming one of its
/// keys refused `AlreadyBound`, and the leg on `dialled` reaching bob, which
/// answers and ends it.
async fn a_live_key_stays_its_calls(routing: CallRouting, taker: CallRouting, dialled: &str) {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let holder = scene.core.network(routing.leg(called(), "bob"));
    let bob = holder.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let taker = scene.core.network(taker.leg(called(), "carol"));
    let refused = taker.bind_udp(BindUdpOpts::new(called(), 16)).await.err().expect("a held key");
    assert_eq!(refused.reason, BindErrorReason::AlreadyBound);
    assert_eq!(scene.core.stats().token_collision.load(Relaxed), 1);

    let leg = invite_to_called(dialled, TO, "held@192.0.2.1", "");
    scene.sut_send(&leg, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), call_id(&leg));
    answer_and_hang_up(&scene, bob.as_ref(), &leg).await;
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    drop((bob, holder));
    assert_eq!(scene.core.registry_size(), 0);
}

/// A further key equal to a live call's number is refused, and the leg on
/// that number reaches the live call.
#[tokio::test(start_paused = true)]
async fn a_further_key_equal_to_a_live_calls_number_is_refused() {
    let taker = CallRouting::new("5550802").key("5550801");
    a_live_key_stays_its_calls(CallRouting::new("5550801"), taker, "5550801").await;
}

/// A number equal to a live call's further key is refused, and the leg on
/// that key reaches the live call.
#[tokio::test(start_paused = true)]
async fn a_number_equal_to_a_live_calls_further_key_is_refused() {
    let holder = CallRouting::new("5550811").key("5550812");
    a_live_key_stays_its_calls(holder, CallRouting::new("5550812"), "5550812").await;
}

/// A call refused one of its keys holds none of them: its free number and
/// its free further key stay free, and a later call binds them and takes its
/// leg on the further key.
#[tokio::test(start_paused = true)]
async fn a_call_refused_one_key_holds_none_of_them() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let holder =
        scene.core.network(CallRouting::new("5550821").key("5550822").leg(called(), "bob"));
    let bob = holder.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let before = scene.core.registry_size();
    let refused = scene
        .core
        .network(CallRouting::new("5550823").key("5550824").key("5550822").leg(called(), "carol"));
    let held = refused.bind_udp(BindUdpOpts::new(called(), 16)).await.err().expect("a held key");
    assert_eq!(held.reason, BindErrorReason::AlreadyBound);
    assert_eq!(scene.core.registry_size(), before, "the refused call holds no key");

    let later =
        scene.core.network(CallRouting::new("5550823").key("5550824").leg(called(), "dave"));
    let dave = later.bind_udp(BindUdpOpts::new(called(), 16)).await.expect("both keys are free");
    let leg = invite_to_called("5550824", TO, "free@192.0.2.1", "");
    scene.sut_send(&leg, called()).await;
    assert_eq!(call_id(&recv(dave.as_ref()).await), call_id(&leg));
    answer_and_hang_up(&scene, dave.as_ref(), &leg).await;
    assert!(silent(bob.as_ref()).await);
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    drop((bob, holder, dave, later));
    assert_eq!(scene.core.registry_size(), 0);
}

/// A call that ended not clean, its leg never taken, releases its keys not
/// clean before its endpoint drops. A bind claiming its number or its further
/// key, as a token or as a further key, is held back until the hold passed,
/// so the new leg the system dials late on its number reaches no call. Then a
/// call binds both keys and takes a leg on one; it ends clean, and its keys
/// are free at once.
#[tokio::test(start_paused = true)]
async fn a_call_released_not_clean_holds_each_of_its_keys_back_until_the_hold_passed() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let both = || CallRouting::new("5550301").key("5550302");
    let ended = scene.core.network(both().leg(called(), "bob"));
    let bob = ended.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    ended.release_keys(false);
    drop((bob, ended));

    let claims = [
        CallRouting::new("5550301"),
        CallRouting::new("5550302"),
        CallRouting::new("5550399").key("5550301"),
        CallRouting::new("5550398").key("5550302"),
    ];
    for routing in claims {
        let net = scene.core.network(routing.leg(called(), "carol"));
        let held = net.bind_udp(BindUdpOpts::new(called(), 16)).await.err().expect("a cooling key");
        assert_eq!(held.reason, BindErrorReason::HeldBack);
    }
    assert_eq!(scene.core.registry_size(), 0, "a held-back call holds no key");
    scene.sut_send(&invite_to_called("5550301", TO, "late@192.0.2.1", ""), called()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(scene.core.stats().orphan_unknown_token.load(Relaxed), 1, "the late leg");

    tokio::time::sleep(sip_mux::RELEASE_HOLD).await;
    let next = scene.core.network(both().leg(called(), "bob"));
    let bob = next.bind_udp(BindUdpOpts::new(called(), 16)).await.expect("the hold passed");
    let on_key = invite_to_called("5550302", TO, "next@192.0.2.1", "");
    scene.sut_send(&on_key, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), call_id(&on_key));
    answer_and_hang_up(&scene, bob.as_ref(), &on_key).await;
    next.release_keys(true);
    drop((bob, next));

    let again = scene.core.network(CallRouting::new("5550302").leg(called(), "dave"));
    let dave = again.bind_udp(BindUdpOpts::new(called(), 16)).await.expect("released clean");
    drop((dave, again));
    assert_eq!(scene.core.registry_size(), 0);
}

/// A call refused a key another call holds releases nothing, not even not
/// clean: the holder's key, released clean as its call ended, binds again at
/// once, and so does the refused call's own number.
#[tokio::test(start_paused = true)]
async fn a_call_refused_its_keys_releases_none_of_them() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let holder = scene.core.network(CallRouting::new("5550311").leg(called(), "bob"));
    let bob = holder.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let refused =
        scene.core.network(CallRouting::new("5550312").key("5550311").leg(called(), "carol"));
    let taken = refused.bind_udp(BindUdpOpts::new(called(), 16)).await.err().expect("a held key");
    assert_eq!(taken.reason, BindErrorReason::AlreadyBound);
    refused.release_keys(false);
    holder.release_keys(true);
    drop((bob, holder));

    let next = scene.core.network(CallRouting::new("5550311").key("5550312").leg(called(), "dave"));
    let dave = next.bind_udp(BindUdpOpts::new(called(), 16)).await.expect("no key cools");
    let leg = invite_to_called("5550312", TO, "next@192.0.2.1", "");
    scene.sut_send(&leg, called()).await;
    assert_eq!(call_id(&recv(dave.as_ref()).await), call_id(&leg));
    answer_and_hang_up(&scene, dave.as_ref(), &leg).await;
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    next.release_keys(true);
    drop((dave, next));
    assert_eq!(scene.core.registry_size(), 0);
}

/// A call whose legs never arrive is reaped with every key it holds: its
/// numbers route nowhere after, and nothing of it stays registered.
#[tokio::test(start_paused = true)]
async fn a_reaped_call_takes_its_keys_with_it() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let net = scene.core.network(CallRouting::new("5550701").key("5550702").leg(called(), "bob"));
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    tokio::time::sleep(RECV * 4 + RECV + Duration::from_secs(1)).await;
    assert_eq!(scene.core.stats().pending_expired.load(Relaxed), 1);
    assert_eq!(scene.core.registry_size(), 0, "the reaped call's keys stayed registered");
    scene.sut_send(&invite_to_called("5550702", TO, "late@192.0.2.1", ""), called()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(scene.core.stats().orphan_unknown_token.load(Relaxed), 1);
    assert!(bob.recv().await.is_none(), "the reaped receiver's inbox is closed");
}

/// A call reaped before its leg came, its endpoint still alive, and a later
/// call bound on the same number with a further key: the reaped call's
/// endpoint dropping afterwards leaves the later call's slot whole, so the
/// later call takes its legs on its number and on its further key.
#[tokio::test(start_paused = true)]
async fn a_reaped_calls_late_drop_leaves_the_next_call_on_its_number() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let reaped = scene.core.network(CallRouting::new("5550711").leg(called(), "bob"));
    let reaped_bob = reaped.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    tokio::time::sleep(RECV * 4 + RECV + Duration::from_secs(1)).await;
    assert_eq!(scene.core.stats().pending_expired.load(Relaxed), 1);

    let next = scene.core.network(CallRouting::new("5550711").key("5550712").leg(called(), "bob"));
    let bob = next.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    drop((reaped_bob, reaped));

    let on_number = invite_to_called("5550711", TO, "number@192.0.2.1", "");
    scene.sut_send(&on_number, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), call_id(&on_number));
    answer_and_hang_up(&scene, bob.as_ref(), &on_number).await;
    let on_key = invite_to_called("5550712", TO, "key@192.0.2.1", "");
    scene.sut_send(&on_key, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), call_id(&on_key));
    answer_and_hang_up(&scene, bob.as_ref(), &on_key).await;
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    drop((bob, next));
    assert_eq!(scene.core.registry_size(), 0);
}

/// A call declaring two endpoints of one label on one socket, reaped before
/// its first endpoint's leg came, binds its second endpoint afterwards; the
/// first endpoint dropping then leaves the second whole, which takes the leg
/// on the call's number.
#[tokio::test(start_paused = true)]
async fn a_reaped_endpoints_drop_leaves_a_later_endpoint_of_its_label() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let net =
        scene.core.network(CallRouting::new("5550741").leg(called(), "bob").leg(called(), "bob"));
    let reaped = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    tokio::time::sleep(RECV * 4 + RECV + Duration::from_secs(1)).await;
    assert_eq!(scene.core.stats().pending_expired.load(Relaxed), 1);
    let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.expect("its number is free");
    drop(reaped);

    let leg = invite_to_called("5550741", TO, "relabel@192.0.2.1", "");
    scene.sut_send(&leg, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), call_id(&leg));
    answer_and_hang_up(&scene, bob.as_ref(), &leg).await;
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    drop((bob, net));
    assert_eq!(scene.core.registry_size(), 0);
}

/// Two endpoints of one call with one label on one socket, each claiming
/// the leg on its own number: the second dropping leaves the first, which
/// takes the leg its claim names.
#[tokio::test(start_paused = true)]
async fn an_endpoints_drop_leaves_another_endpoint_of_its_label() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let routing = CallRouting::new("5550731")
        .key("5550732")
        .claim(called(), "bob", ClaimRule::RuriUser("5550731".into()))
        .claim(called(), "bob", ClaimRule::RuriUser("5550732".into()));
    let net = scene.core.network(routing);
    let first = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let second = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    drop(second);

    let leg = invite_to_called("5550731", TO, "label@192.0.2.1", "");
    scene.sut_send(&leg, called()).await;
    assert_eq!(call_id(&recv(first.as_ref()).await), call_id(&leg));
    answer_and_hang_up(&scene, first.as_ref(), &leg).await;
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    drop((first, net));
    assert_eq!(scene.core.registry_size(), 0);
}
