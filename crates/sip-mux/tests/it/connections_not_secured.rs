//! A connection the system opened to a party and that no SIP came of: why it was not
//! secured is told, and a limit of this side is counted apart from a fault of the other's, and
//! a handshake too slow, which nothing lays to either, apart from both.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sip_clock::Clock;
use sip_mux::connections::{ConnectedParty, OverConnections};
use sip_mux::{Correlation, EndpointSpec, MuxCore, Role};
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork};
use sip_net_testkit::{PeersByAddress, SimulatedSignalingNetwork};

use crate::wire::{called, invite_to_called, RECV};

/// Secures no connection: for the reason it states, or, for none, without an end.
struct Unsecured(Option<Insecure>);

#[async_trait]
impl Securing for Unsecured {
    async fn accept(&self, _: ByteStream, _: Ends) -> Result<Secured, Insecure> {
        match self.0 {
            Some(why) => Err(why),
            None => std::future::pending().await,
        }
    }

    async fn connect(&self, _: ByteStream, _: Ends, _: &PeerName) -> Result<Secured, Insecure> {
        Err(Insecure::Broken)
    }

    fn expected(&self, _: SocketAddr) -> Vec<PeerName> {
        Vec::new()
    }
}

/// What the log holds of the one connection the system opens to a party that `securing`
/// secures, and how many this side is told to have turned away for a limit of its own.
async fn tried(securing: Unsecured, listens: bool) -> (Vec<serde_json::Value>, u64) {
    let sim = Arc::new(SimulatedSignalingNetwork::new(1));
    let party = ConnectedParty { at: called(), securing: Arc::new(securing), listens };
    let over = OverConnections::new(sim.clone(), vec![party], Clock::test_at(0)).expect("one");
    let specs = vec![EndpointSpec { addr: called(), role: Role::Callee }];
    let (correlation, clock) = (Correlation::header("X-Corr"), Clock::test_at(0));
    let core = MuxCore::bind_on(&over, specs, correlation, 64, 8, RECV, clock).await;
    let core = core.expect("binds");
    let from = "192.0.2.9:5071".parse().expect("an address");
    let opts = BindStreamOpts::new(BindUdpOpts::new(from, 16));
    let system = sim.bind_stream(opts.secured_by(Arc::new(PeersByAddress))).await.expect("binds");
    let invite = invite_to_called("5550100", "5550100", "one@192.0.2.9", "X-Corr: key\r\n");
    let _ = system.send_to(&invite, called()).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    let lines = over.log().lines(0, 0);
    let events = lines.lines().map(|line| serde_json::from_str(line).expect("JSON")).collect();
    (events, core.turned_away())
}

#[tokio::test(start_paused = true)]
async fn a_connection_not_secured_is_logged_with_its_reason() {
    for (why, said, is_ours) in [
        (Some(Insecure::Untrusted), "untrusted", false),
        (Some(Insecure::NoCertificate), "no_certificate", false),
        (Some(Insecure::Fault), "fault", true),
        (None, "slow", false),
    ] {
        let (events, turned_away) = tried(Unsecured(why), true).await;
        assert!(!events.is_empty(), "{said}: nothing is told");
        for event in &events {
            assert_eq!((&event["happened"], &event["why"]), (&"unsecured".into(), &said.into()));
            assert_eq!(event["isOwn"], false);
        }
        assert_eq!(turned_away > 0, is_ours, "{said}: {turned_away}");
    }
}

/// The refusal of a party the system may not connect to stays what it is.
#[tokio::test(start_paused = true)]
async fn a_party_that_does_not_listen_refuses_and_says_no_other_reason() {
    let (events, turned_away) = tried(Unsecured(Some(Insecure::Untrusted)), false).await;
    assert!(!events.is_empty() && events.iter().all(|event| event["happened"] == "refused"));
    assert_eq!(turned_away, 0);
}
