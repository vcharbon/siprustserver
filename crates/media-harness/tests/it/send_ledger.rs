//! A scene's send ledger fails a test on a refused send it did not declare,
//! at its check or at its drop, and passes one it declared, on a fabric
//! that refuses every send to bob.

use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use media_harness::player::{Player, PlayerConfig};
use media_harness::SendLedger;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

const ALICE: &str = "192.0.2.10:49170";
const BOB: &str = "198.51.100.20:5004";

fn addr(party: &str) -> SocketAddr {
    party.parse().unwrap()
}

/// Alice, watched by `ledger`, says one frame to bob, which the fabric
/// refuses.
async fn alice_refused_once(ledger: &SendLedger) -> Player {
    let bob = addr(BOB);
    let net = SimulatedSignalingNetwork::new(10)
        .with_send_fault(Arc::new(move |_, to| (to == bob).then(|| "bob unreachable".into())));
    let endpoint = net.bind_udp(BindUdpOpts::new(addr(ALICE), 8)).await.unwrap();
    let alice = Player::new(endpoint, PlayerConfig::for_address(addr(ALICE))).unwrap();
    ledger.watch("alice", &alice);
    let sent = alice.say(vec![0; 160], bob).await.unwrap();
    assert_eq!((sent.packets, sent.refused), (0, 1));
    alice
}

fn panic_message(outcome: std::thread::Result<()>) -> String {
    *outcome.unwrap_err().downcast::<String>().unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_refused_send_left_undeclared_fails_the_check() {
    let ledger = SendLedger::default();
    alice_refused_once(&ledger).await.stop().await;
    let outcome = catch_unwind(AssertUnwindSafe(|| ledger.check()));
    assert_eq!(panic_message(outcome), "refused sends: alice refused 1, declared 0");
}

#[tokio::test(start_paused = true)]
async fn a_ledger_dropped_unchecked_checks_itself() {
    let ledger = SendLedger::default();
    alice_refused_once(&ledger).await.stop().await;
    let outcome = catch_unwind(AssertUnwindSafe(move || drop(ledger)));
    assert_eq!(panic_message(outcome), "refused sends: alice refused 1, declared 0");
}

#[tokio::test(start_paused = true)]
async fn a_refused_send_declared_passes_the_check() {
    let ledger = SendLedger::default();
    let alice = alice_refused_once(&ledger).await;
    ledger.declare_refused("alice", 1);
    alice.stop().await;
    ledger.check();
}
