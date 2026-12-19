//! The property's own records against a relay that misroutes: a test relay
//! with a fault of its own fails the case by what the players heard, before
//! the media rules judge the run. Each fault is caught by one record: the
//! caller hears a fork not attached; a fork not attached hears the caller;
//! the caller misses packets of the attached fork that the table lets
//! cross.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use b2bua::anchor::Direction;
use scenario_harness::expect_failure;
use sip_net::{SignalingNetwork, UdpPacket};

use super::{run, Answer, Step, Steps};
use crate::forked::{FORK_A, FORK_B};
use scenario_harness::faulty_relay::{faulty, Fault};

/// Fork B's second address, where it moves in [`moved_in_force`].
const FORK_B2: &str = "198.51.100.21:5042";

/// The relay reads the packets of `from`, a fork not attached, as though
/// they came from `as_`, the fork attached: it forwards them to the caller.
struct Disguises {
    from: SocketAddr,
    as_: SocketAddr,
}

impl Fault for Disguises {
    fn read(&self, mut packet: UdpPacket) -> Option<UdpPacket> {
        if packet.src == self.from {
            packet.src = self.as_;
        }
        Some(packet)
    }
}

/// The relay sends what it owes `to` to `instead`.
struct Strays {
    to: SocketAddr,
    instead: SocketAddr,
}

impl Fault for Strays {
    fn send(&self, dst: SocketAddr) -> Option<SocketAddr> {
        Some(if dst == self.to { self.instead } else { dst })
    }
}

/// The relay keeps `count` packets of `from`, those after its first
/// `after`.
struct Keeps {
    from: SocketAddr,
    after: usize,
    count: usize,
    read: AtomicUsize,
}

impl Fault for Keeps {
    fn read(&self, packet: UdpPacket) -> Option<UdpPacket> {
        if packet.src != self.from {
            return Some(packet);
        }
        let n = self.read.fetch_add(1, Ordering::SeqCst) + 1;
        (n <= self.after || n > self.after + self.count).then_some(packet)
    }
}

/// Fork A claims early media toward the caller and is attached; fork B
/// states a description that claims none and speaks aside; fork A answers.
fn fork_a_claims() -> Vec<Step> {
    vec![
        Step::Reliable {
            fork: 0,
            described: true,
            early_media: Some(Direction::SendRecv),
            on_prack: None,
        },
        Step::Reliable { fork: 1, described: true, early_media: None, on_prack: None },
        Step::Answers { fork: 0, sdp: Answer::Own },
    ]
}

/// Fork B states a description, fork A one stating `P-Early-Media:
/// inactive`, which takes the attachment; then fork B's unreliable 183
/// moves it to [`FORK_B2`], which takes it back. Toward the caller each
/// copy names the relay's address, so on her leg fork A stays attached and
/// withholds: the media rules owe the relay nothing of fork B there.
fn moved_in_force() -> Vec<Step> {
    vec![
        Step::Unreliable { fork: 1, described: true, early_media: None, moves: false },
        Step::Reliable {
            fork: 0,
            described: true,
            early_media: Some(Direction::Inactive),
            on_prack: None,
        },
        Step::Unreliable { fork: 1, described: true, early_media: None, moves: true },
        Step::Answers { fork: 1, sdp: Answer::Own },
    ]
}

/// Case `name` of `steps` on a test relay of `fault`; its panic.
async fn fails_on(name: &str, steps: Vec<Step>, fault: impl Fault) -> String {
    let fault: Arc<dyn Fault> = Arc::new(fault);
    let network = move |recorded: Arc<dyn SignalingNetwork>| faulty(recorded, fault);
    let failed = expect_failure(async {
        run((name, name), Steps::written(steps), network).await;
    })
    .await;
    failed.panic
}

/// The relay forwards to the caller the packets of fork B, which is not
/// attached: the caller's own record fails the case.
#[tokio::test(start_paused = true)]
async fn a_relay_forwarding_a_fork_not_attached_to_the_caller_fails_the_property() {
    let fault = Disguises { from: FORK_B.parse().unwrap(), as_: FORK_A.parse().unwrap() };
    let panic = fails_on("forked-property-forwards-aside", fork_a_claims(), fault).await;
    assert!(panic.contains("the caller heard a stream of a fork not attached"), "{panic}");
}

/// The relay sends the caller's packets owed to fork A, attached, to fork
/// B: fork B's own record fails the case.
#[tokio::test(start_paused = true)]
async fn a_relay_sending_the_caller_to_a_fork_not_attached_fails_the_property() {
    let fault = Strays { to: FORK_A.parse().unwrap(), instead: FORK_B.parse().unwrap() };
    let panic = fails_on("forked-property-strays-aside", fork_a_claims(), fault).await;
    assert!(panic.contains("a fork heard the caller's stream played toward"), "{panic}");
}

/// The relay keeps six packets of fork B once it moved in force, which the
/// table lets cross toward the caller and the media rules do not owe: the
/// caller's own record fails the case.
#[tokio::test(start_paused = true)]
async fn a_relay_keeping_the_attached_forks_packets_from_the_caller_fails_the_property() {
    let fault =
        Keeps { from: FORK_B2.parse().unwrap(), after: 9, count: 6, read: AtomicUsize::new(0) };
    let panic = fails_on("forked-property-keeps-attached", moved_in_force(), fault).await;
    assert!(panic.contains("the caller heard of an attached fork's stream"), "{panic}");
}
