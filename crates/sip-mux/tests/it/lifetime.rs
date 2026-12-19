//! A call's declared wait for its legs: a leg dialled late in a long call
//! still reaches its endpoint, a leg that never comes is reaped once the
//! wait ended.

use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use sip_mux::{CallRouting, Correlation};
use sip_net::{BindUdpOpts, SignalingNetwork};

use crate::wire::{answer_and_hang_up, call_id, called, invite_to_called, recv, Scene, RECV};

const WAIT: Duration = Duration::from_secs(600);

/// Two calls declare a wait of ten minutes, past four pending ttls. One leg
/// is dialled after five ttls and reaches its endpoint; the other never
/// comes, and its receiver is reaped once the ten minutes ended, not before.
#[tokio::test(start_paused = true)]
async fn a_declared_wait_keeps_a_late_leg_pending() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let dialled =
        scene.core.network(CallRouting::new("5550901").pending_for(WAIT).leg(called(), "bob"));
    let bob = dialled.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let never =
        scene.core.network(CallRouting::new("5550902").pending_for(WAIT).leg(called(), "carol"));
    let carol = never.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();

    tokio::time::sleep(RECV * 5).await;
    let late = invite_to_called("5550901", "5550901", "late@192.0.2.1", "");
    scene.sut_send(&late, called()).await;
    assert_eq!(call_id(&recv(bob.as_ref()).await), "late@192.0.2.1");
    answer_and_hang_up(&scene, bob.as_ref(), &late).await;
    assert_eq!(scene.core.stats().pending_expired.load(Relaxed), 0);

    tokio::time::sleep(WAIT - RECV * 5 + RECV + Duration::from_secs(1)).await;
    assert_eq!(scene.core.stats().pending_expired.load(Relaxed), 1);
    assert!(carol.recv().await.is_none(), "the reaped receiver's inbox is closed");
    assert_eq!(scene.orphans(), 0);
}
