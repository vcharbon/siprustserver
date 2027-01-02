//! What a user of the mux reaches beside its calls' legs: a bind at an
//! address the mux defines no endpoint at made on another network, each
//! orphan handed to an observer as it is counted with the key it carries,
//! when a datagram arrived, and the instant a key's cooling ends.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sip_mux::{CallRouting, Correlation, RELEASE_HOLD};
use sip_net::{BindErrorReason, BindUdpOpts, SignalingNetwork};
use tokio::time::Instant;

use crate::wire::{called, invite_to_called, recv, Scene};

/// An orphan's reason and the key read from it, as an observer took them.
type Orphaned = (String, Option<String>);

/// An address the mux defines no endpoint at.
fn apart() -> SocketAddr {
    "192.0.2.30:5064".parse().unwrap()
}

/// A call's network with others binds at an address the mux defines none
/// at on them: the system reaches that endpoint directly, the mux counts no
/// orphan and holds nothing for it.
#[tokio::test(start_paused = true)]
async fn a_bind_apart_from_the_mux_is_made_on_the_other_network() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let net = scene.core.network(CallRouting::new("5550301")).with_others(scene.fabric());
    let own = net.bind_udp(BindUdpOpts::new(apart(), 16)).await.expect("bound on the others");
    assert_eq!(own.local_addr(), apart());

    let invite = invite_to_called("5550301", "5550301", "apart@192.0.2.1", "");
    scene.sut_send(&invite, apart()).await;
    assert_eq!(recv(own.as_ref()).await, invite);
    assert_eq!(scene.orphans(), 0);
    assert_eq!(scene.core.registry_size(), 0);
}

/// Without others, the same bind is refused.
#[tokio::test(start_paused = true)]
async fn a_bind_apart_from_the_mux_with_no_other_network_is_refused() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let net = scene.core.network(CallRouting::new("5550302"));
    let refused = net.bind_udp(BindUdpOpts::new(apart(), 16)).await.err().map(|e| e.reason);
    assert_eq!(refused, Some(BindErrorReason::OsError));
}

/// An INVITE whose key no call holds reaches the observer as an
/// `unknown_token` orphan, the key the correlation reads from it beside;
/// a second observer is refused.
#[tokio::test(start_paused = true)]
async fn each_orphan_reaches_the_observer_with_its_key() {
    let correlation = Correlation::ruri_user();
    let scene = Scene::new(correlation.clone()).await;
    let seen: Arc<Mutex<Vec<Orphaned>>> = Arc::default();
    let observed = {
        let seen = seen.clone();
        scene.core.on_orphan(move |reason, raw| {
            seen.lock().unwrap().push((reason.to_string(), correlation.key(raw)));
        })
    };
    assert!(observed);
    assert!(!scene.core.on_orphan(|_, _| {}), "one observer per mux");

    scene.sut_send(&invite_to_called("5550303", "5550100", "nobody@192.0.2.1", ""), called()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen, vec![("unknown_token".to_string(), Some("5550303".to_string()))]);
}

/// A key released not clean cools until one [`RELEASE_HOLD`] from its
/// release, and no longer after it; one released clean does not cool.
#[tokio::test(start_paused = true)]
async fn a_cooling_key_states_when_its_cooling_ends() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let failed = scene.core.network(CallRouting::new("5550304").leg(called(), "bob"));
    let bob = failed.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let released_at = Instant::now();
    failed.release_keys(false);
    drop((bob, failed));
    assert_eq!(scene.core.cooling_until("5550304"), Some(released_at + RELEASE_HOLD));

    tokio::time::sleep(RELEASE_HOLD).await;
    assert_eq!(scene.core.cooling_until("5550304"), None);

    let ended = scene.core.network(CallRouting::new("5550305").leg(called(), "carol"));
    let carol = ended.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    ended.release_keys(true);
    drop((carol, ended));
    assert_eq!(scene.core.cooling_until("5550305"), None);
}

/// A call's datagram states when its socket read it, however long the call
/// then leaves it in its inbox.
#[tokio::test(start_paused = true)]
async fn a_datagram_states_the_instant_its_socket_read_it() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let call = scene.core.network(CallRouting::new("5550305").leg(called(), "5550305"));
    let bob = call.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let transit = Duration::from_millis(1);
    let sent = Instant::now();
    scene.sut_send(&invite_to_called("5550305", "5550305", "dated@192.0.2.1", ""), called()).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let taken = bob.try_recv().expect("the INVITE waits");
    assert_eq!(taken.arrived, Some(sent + transit));
}
