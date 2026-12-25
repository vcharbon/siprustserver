//! From where a peer is expected: places are kept for it, and nothing else is given.

use std::net::IpAddr;
use std::sync::Arc;

use sip_net::stream::{Insecure, PeerName, Securing};
use sip_tls::{Destination, KnownAddresses, RecentPeers, Tls, TlsSettings};
use sip_tls_testkit::{Holder, TestAuthority};

use crate::dialling::{dialled, server, trunk, TRUNK};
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

/// The addresses of one network are one host's to take.
#[tokio::test]
async fn a_destination_is_known_by_its_ipv6_network() {
    let world = World::new();
    let place: std::net::SocketAddr = "[2001:db8:1:2::5]:5061".parse().expect("an address");
    let destination = Destination { place: place.into(), ..trunk(&world.ours) };
    let settings = TlsSettings { destinations: vec![destination], ..world.settings() };
    let tls = Tls::new(&settings, clock()).expect("serves");
    let is_known = |text: &str| tls.knows(text.parse().expect("an address"));
    assert!(is_known("2001:db8:1:2::9") && !is_known("2001:db8:1:3::5"));
}

/// The address of a peer that never leaves is known for as long, and for as long again
/// once it left.
#[tokio::test(start_paused = true)]
async fn a_peer_that_stays_connected_is_remembered() {
    let world = World::new();
    let known_addresses: Option<Arc<dyn KnownAddresses>> = Some(Arc::new(RecentPeers::default()));
    let settings = TlsSettings { known_addresses, ..world.settings() };
    let tls = Tls::new(&settings, clock()).expect("serves");
    let secured = met(&tls, at(7), HERE, client(&world.a_box())).await.0.expect("secured");
    let watched = tokio::spawn(secured.unfit);
    let hour = std::time::Duration::from_secs(3_600);
    tokio::time::sleep(hour * 60).await;
    assert!(!watched.is_finished() && knows(&tls, 7));
    watched.abort();
    tokio::time::sleep(hour * 23).await;
    assert!(knows(&tls, 7));
    tokio::time::sleep(hour * 2).await;
    assert!(!knows(&tls, 7));
}

/// The addresses it was told of.
#[derive(Default)]
struct Noted(std::sync::Mutex<Vec<IpAddr>>);

impl KnownAddresses for Noted {
    fn proved(&self, address: IpAddr, _: &PeerName) {
        self.0.lock().expect("notes").push(address);
    }

    fn knows(&self, _: IpAddr) -> bool {
        false
    }
}

/// Where this side connects to is no address a peer comes from, however long it stays.
#[tokio::test(start_paused = true)]
async fn an_address_this_side_connects_to_is_not_remembered() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let shows = carriers.issue(&Holder::of(&[TRUNK]));
    let noted = Arc::new(Noted::default());
    let settings = TlsSettings {
        destinations: vec![trunk(&carriers)],
        known_addresses: Some(noted.clone()),
        ..world.settings()
    };
    let tls = Tls::new(&settings, clock()).expect("serves");
    let hour = std::time::Duration::from_secs(3_600);
    let to_trunk = dialled(&tls, 5, server(&shows, &shows, V13)).await.0.expect("secured");
    let from_a_box = met(&tls, at(7), HERE, client(&world.a_box())).await.0.expect("secured");
    let watched = [to_trunk.unfit, from_a_box.unfit].map(tokio::spawn);
    tokio::time::sleep(hour).await;
    assert!(watched.iter().all(|one| !one.is_finished()));
    let noted = noted.0.lock().expect("notes").clone();
    assert!(noted.len() > 2 && noted.iter().all(|one| *one == at(7).ip()), "{noted:?}");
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
