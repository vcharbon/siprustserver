//! An open connection is judged again: as the settings change, and from time to
//! time.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::ResolvesClientCert;
use rustls::sign::CertifiedKey;
use rustls::SignatureScheme;
use sip_net::stream::{Insecure, Unfit};
use sip_tls::{NamedPeers, PeerEntry, Tls, TlsSettings};
use sip_tls_testkit::{Holder, Issued, DAY, NOW};
use tokio::time::timeout;

use crate::setup::*;

async fn connected(tls: &Tls, issued: &Issued) -> Unfit {
    met(tls, at(7), HERE, client(issued)).await.0.expect("secured").unfit
}

/// Whether `unfit` tells the connection must end within `seconds`.
async fn ends_within(unfit: &mut Unfit, seconds: u64) -> bool {
    timeout(Duration::from_secs(seconds), unfit).await.is_ok()
}

#[tokio::test(start_paused = true)]
async fn a_peer_is_cut_once_the_settings_accept_it_no_more() {
    let world = World::new();
    let shows = world.a_box();
    type Change<'a> = Box<dyn Fn(&mut TlsSettings) + 'a>;
    let cases: Vec<(&str, bool, Change<'_>)> = vec![
        ("nothing changed", false, Box::new(|_| {})),
        ("another own certificate", false, Box::new(|s| s.own = world.settings().own)),
        (
            "its authority is trusted no more",
            true,
            Box::new(|s| {
                s.authorities = vec![trusted("customers", &world.ours)];
            }),
        ),
        (
            "its name is no peer's",
            true,
            Box::new(|s| {
                s.policy = peers(&[("b.boxes.example", "customers")]);
            }),
        ),
    ];
    for (what, cut, change) in cases {
        let tls = world.tls();
        let mut open = connected(&tls, &shows).await;
        assert!(!ends_within(&mut open, 2).await, "{what}");
        let mut settings = world.settings();
        change(&mut settings);
        tls.replace(&settings).expect("serves");
        assert_eq!(ends_within(&mut open, 6).await, cut, "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_whose_certificate_ends_is_cut() {
    let world = World::new();
    let dates = (NOW - DAY, NOW + 3_600);
    let holder = Holder { dates, ..Holder::of(&["a.boxes.example"]) };
    let tls = world.tls();
    let mut open = connected(&tls, &world.customers.issue(&holder)).await;
    assert!(!ends_within(&mut open, 3_590).await);
    assert!(ends_within(&mut open, 320).await);
}

/// What is meant for a peer already goes on its connection: it does not become
/// that of another.
#[tokio::test(start_paused = true)]
async fn a_peer_the_settings_now_name_otherwise_is_cut() {
    let world = World::new();
    let shows = world.a_box();
    let tls = world.tls();
    let mut open = connected(&tls, &shows).await;
    let renamed = PeerEntry {
        pattern: "a.boxes.example".to_string(),
        authority: None,
        peer: Some(name("another")),
    };
    let mut settings = world.settings();
    settings.policy = Arc::new(NamedPeers::new(vec![renamed]));
    tls.replace(&settings).expect("serves");
    assert_eq!(verdict(&tls, &shows).await.as_deref(), Ok("another"));
    assert!(ends_within(&mut open, 6).await);
}

/// Many connections are not judged in one go as the settings change.
#[tokio::test(start_paused = true)]
async fn connections_are_judged_again_in_turn() {
    let world = World::new();
    let (tls, shows) = (world.tls(), world.a_box());
    let mut open = Vec::new();
    for _ in 0..50 {
        let mut one = connected(&tls, &shows).await;
        assert!(!ends_within(&mut one, 0).await);
        open.push(one);
    }
    let mut settings = world.settings();
    settings.policy = peers(&[("b.boxes.example", "customers")]);
    tls.replace(&settings).expect("serves");
    let started = tokio::time::Instant::now();
    let mut ends = Vec::new();
    for one in open {
        assert!(timeout(Duration::from_secs(6), one).await.is_ok());
        ends.push(started.elapsed());
    }
    ends.dedup();
    assert_eq!(ends.len(), 50, "each in its own turn");
}

#[tokio::test(start_paused = true)]
async fn settings_refused_change_nothing() {
    let world = World::new();
    let (tls, shows) = (world.tls(), world.a_box());
    let mut open = connected(&tls, &shows).await;
    let mut settings = world.settings();
    settings.authorities = vec![trusted("customers", &world.ours)];
    settings.judged_every = Duration::ZERO;
    assert!(tls.replace(&settings).is_err());
    assert!(!ends_within(&mut open, 10).await);
    assert_eq!(verdict(&tls, &shows).await.as_deref(), Ok("a.boxes.example"));
}

/// Settings replaced between a peer's handshake and its first message still
/// judge it.
#[tokio::test(start_paused = true)]
async fn a_connection_made_under_the_old_settings_is_judged_under_the_new() {
    let world = World::new();
    let tls = world.tls();
    let mut open = connected(&tls, &world.a_box()).await;
    let mut settings = world.settings();
    settings.policy = peers(&[("b.boxes.example", "customers")]);
    tls.replace(&settings).expect("serves");
    assert!(ends_within(&mut open, 1).await);
}

/// Replaces the settings as the peer is asked its certificate, and shows it.
struct Meanwhile {
    tls: Arc<Tls>,
    settings: TlsSettings,
    shows: Arc<dyn ResolvesClientCert>,
}

impl std::fmt::Debug for Meanwhile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Meanwhile")
    }
}

impl ResolvesClientCert for Meanwhile {
    fn resolve(&self, hints: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.tls.replace(&self.settings).expect("serves");
        self.shows.resolve(hints, schemes)
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The handshake goes on under the settings it began with; its peer is let in by
/// those served as it ends.
#[tokio::test]
async fn settings_replaced_during_a_handshake_decide_who_is_let_in() {
    let world = World::new();
    let shows = world.a_box();
    let lists = vec![world.customers.revoked(&[shows.serial()], NOW + DAY)];
    let revoking = kept(vec![("customers", &[&world.customers], lists)]).await;
    let dismissing = TlsSettings { policy: peers(&[("b", "customers")]), ..world.settings() };
    let revoking = TlsSettings { revocation: Some(revoking), ..world.settings() };
    for (settings, why) in [(dismissing, Insecure::Unnamed), (revoking, Insecure::Revoked)] {
        for versions in [V13, V12] {
            let tls = Arc::new(world.tls());
            let meanwhile = Meanwhile {
                tls: tls.clone(),
                settings: settings.clone(),
                shows: shown(&shows, &shows),
            };
            let config = client_with(Some(Arc::new(meanwhile)), versions);
            assert_eq!(met(&tls, at(7), HERE, config).await.0.err(), Some(why));
        }
    }
}
