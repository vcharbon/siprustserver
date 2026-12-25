//! From where a peer is expected: places are kept for it, and nothing else is given.

use std::net::IpAddr;
use std::sync::Arc;

use sip_net::stream::{Insecure, PeerName, Securing};
use sip_tls::{KnownAddresses, RecentPeers, Tls, TlsSettings};
use sip_tls_testkit::{Holder, TestAuthority};

use crate::dialling::trunk;
use crate::setup::*;

fn knows(tls: &Tls, last: u8) -> bool {
    tls.knows(at(last).ip())
}

#[tokio::test]
async fn an_address_the_settings_state_for_a_peer_is_known() {
    let world = World::new();
    let settings = TlsSettings {
        destinations: vec![trunk(&world.ours)],
        without_certificate: vec![(at(9).ip(), name("old-gateway"))],
        ..world.settings()
    };
    let tls = Tls::new(&settings, clock()).expect("serves");
    assert_eq!([5, 9, 7].map(|last| knows(&tls, last)), [true, true, false]);
    let mapped: IpAddr = "::ffff:192.0.2.9".parse().expect("an address");
    assert!(tls.knows(mapped));
    let _met = met(&tls, at(7), HERE, client(&world.a_box())).await;
    assert!(!knows(&tls, 7), "nothing is remembered unless the settings say so");
}

/// Who proves nothing makes no address known.
#[tokio::test]
async fn an_address_is_remembered_once_a_peer_proved_itself_there() {
    let world = World::new();
    let known_addresses: Option<Arc<dyn KnownAddresses>> = Some(Arc::new(RecentPeers::default()));
    let settings = TlsSettings { known_addresses, ..world.settings() };
    let tls = Tls::new(&settings, clock()).expect("serves");
    let forged = TestAuthority::new("customers").issue(&Holder::of(&["a.boxes.example"]));
    assert!(met(&tls, at(7), HERE, client(&forged)).await.0.is_err());
    assert!(!knows(&tls, 7));
    assert!(met(&tls, at(7), HERE, client(&world.a_box())).await.0.is_ok());
    assert!(knows(&tls, 7) && !knows(&tls, 8));
    let refused = met(&tls, at(7), HERE, client(&forged)).await.0;
    assert_eq!(refused.err(), Some(Insecure::Untrusted), "a known address proves nothing");
    tls.replace(&settings).expect("serves");
    assert!(knows(&tls, 7), "the memory is the operator's: other settings go on with it");
}

struct Faulty;

impl KnownAddresses for Faulty {
    fn proved(&self, _: IpAddr, _: &PeerName) {
        panic!("a fault of the memory");
    }

    fn knows(&self, _: IpAddr) -> bool {
        panic!("a fault of the memory");
    }
}

#[tokio::test]
async fn a_memory_that_fails_keeps_nobody_out() {
    let world = World::new();
    let settings = TlsSettings { known_addresses: Some(Arc::new(Faulty)), ..world.settings() };
    let tls = Tls::new(&settings, clock()).expect("serves");
    assert!(!knows(&tls, 7));
    assert!(met(&tls, at(7), HERE, client(&world.a_box())).await.0.is_ok());
}
