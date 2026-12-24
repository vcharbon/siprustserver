//! A certificate its authority revoked lets nobody in, and the check that tells
//! so is the operator's choice.

use std::panic::panic_any;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::UnixTime;
use sip_net::stream::Insecure;
use sip_tls::{
    Authority, Destination, Revocation, RevocationCheck, Tls, TlsSettings, VerifiedPath,
};
use sip_tls_testkit::{Holder, Issued, TestAuthority, DAY, NOW};
use tokio::sync::watch;
use tokio::time::timeout;
use webpki::EndEntityCert;

use crate::dialling::{dialled, server, trunk, TRUNK};
use crate::setup::*;

const DUE: i64 = NOW + DAY;
const BOX: &str = "a.boxes.example";

/// The customers' listener, `lists` telling of whom they and those `under` them
/// revoked.
async fn checking(world: &World, under: &[&TestAuthority], lists: Lists) -> TlsSettings {
    let authorities = [&[&world.customers], under].concat();
    let revocation = kept(vec![("customers", &authorities, lists)]).await;
    TlsSettings { revocation: Some(revocation), ..world.settings() }
}

/// Whether the connection `shows` opened under the plain settings ends within
/// 20 s of `settings`, and what a new one draws then.
async fn after(world: &World, shows: &Issued, settings: &TlsSettings) -> (bool, Option<Insecure>) {
    let tls = Tls::new(&TlsSettings { revocation: None, ..settings.clone() }, clock());
    let tls = tls.expect("serves");
    let open = met(&tls, at(7), HERE, client(shows)).await.0;
    let mut open =
        open.unwrap_or_else(|why| panic!("{why:?} {}", world.settings().server_names[0]));
    tls.replace(settings).expect("serves");
    let is_cut = timeout(Duration::from_secs(20), &mut open.unfit).await.is_ok();
    (is_cut, verdict(&tls, shows).await.err())
}

#[tokio::test(start_paused = true)]
async fn whom_an_authority_revoked_is_cut_and_refused() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let shows = region.issue(&Holder::of(&[BOX]));
    let (root, of_region) = (&world.customers, &region);
    let (revoked, untold) = (Insecure::Revoked, Insecure::RevocationUnknown);
    for (what, lists, cut, refused) in [
        ("nobody", vec![root.revoked(&[], DUE), of_region.revoked(&[], DUE)], false, None),
        (
            "the peer",
            vec![root.revoked(&[], DUE), of_region.revoked(&[shows.serial()], DUE)],
            true,
            Some(revoked),
        ),
        (
            "who issued it",
            vec![root.revoked(&[region.serial()], DUE), of_region.revoked(&[], DUE)],
            true,
            Some(revoked),
        ),
        (
            "the peer, no list telling of who issued it",
            vec![of_region.revoked(&[shows.serial()], DUE)],
            true,
            Some(revoked),
        ),
        ("no list telling of the peer", vec![root.revoked(&[], DUE)], false, Some(untold)),
        (
            "no list telling of who issued it",
            vec![of_region.revoked(&[], DUE)],
            false,
            Some(untold),
        ),
        (
            "the peer, by another authority of that name",
            vec![
                root.revoked(&[], DUE),
                TestAuthority::new("region").revoked(&[shows.serial()], DUE),
            ],
            false,
            Some(untold),
        ),
    ] {
        let settings = checking(&world, &[&region], lists).await;
        assert_eq!(after(&world, &shows, &settings).await, (cut, refused), "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_revoked_server_is_cut_and_refused() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let shows = carriers.issue(&Holder::of(&[TRUNK]));
    let settings = || TlsSettings { destinations: vec![trunk(&carriers)], ..world.settings() };
    let tls = Tls::new(&settings(), clock()).expect("serves");
    let mut open = dialled(&tls, 5, server(&shows, &shows, V13)).await.0.expect("secured").unfit;
    let lists = vec![carriers.revoked(&[shows.serial()], DUE)];
    let revocation = Some(kept(vec![("carriers", &[&carriers], lists)]).await);
    tls.replace(&TlsSettings { revocation, ..settings() }).expect("serves");
    assert!(timeout(Duration::from_secs(20), &mut open).await.is_ok());
    let refused = dialled(&tls, 5, server(&shows, &shows, V13)).await.0.err();
    assert_eq!(refused, Some(Insecure::Revoked));
}

/// A list says nothing of what another authority issued, whatever names and keys
/// come with it: to certify the public key of an authority under its name takes
/// nothing of it.
#[tokio::test(start_paused = true)]
async fn a_customer_revokes_nobody_of_another() {
    let (world, rival) = (World::new(), TestAuthority::new("rival"));
    let namesake = rival.subordinate("customers");
    let shows = world.customers.issue(&Holder::of(&["x.a.example"]));
    let certificates = vec![
        rival.certificate(),
        namesake.certificate(),
        world.customers.also_under(&rival, "customers"),
    ];
    for serial in [shows.serial(), world.customers.serial()] {
        let of_b = vec![rival.revoked(&[], DUE), namesake.revoked(&[serial], DUE)];
        let of_a = vec![world.customers.revoked(&[], DUE)];
        let settings = TlsSettings {
            authorities: vec![
                Authority::new("b", certificates.clone()).expect("reads"),
                trusted("a", &world.customers),
            ],
            policy: peers(&[("*.a.example", "a"), ("*.b.example", "b")]),
            revocation: Some(
                kept(vec![("b", &[&rival, &namesake], of_b), ("a", &[&world.customers], of_a)])
                    .await,
            ),
            ..world.settings()
        };
        assert_eq!(after(&world, &shows, &settings).await, (false, None));
    }
}

/// A peer an authority vouches for by a path that is sound is that authority's
/// peer, whatever else it shows and in whatever order.
#[tokio::test(start_paused = true)]
async fn one_sound_path_is_enough_in_any_order() {
    let (world, second) = (World::new(), TestAuthority::new("second"));
    let region = world.customers.subordinate("region");
    let other = region.also_under(&second, "region");
    let shows = region.issue(&Holder::of(&[BOX]));
    let own = shows.chain[0].clone();
    let both = vec![world.customers.certificate(), second.certificate()];
    let signers = [&world.customers, &second, &region];
    let of_customers = |serials: &[_]| world.customers.revoked(serials, DUE);
    for (lists, refused) in [
        (vec![of_customers(&[region.serial()]), second.revoked(&[], DUE)], None),
        (vec![of_customers(&[region.serial()])], Some(Insecure::Revoked)),
    ] {
        let lists = [lists, vec![region.revoked(&[], DUE)]].concat();
        let settings = TlsSettings {
            authorities: vec![Authority::new("customers", both.clone()).expect("reads")],
            revocation: Some(kept(vec![("customers", &signers, lists)]).await),
            ..world.settings()
        };
        let tls = Tls::new(&settings, clock()).expect("serves");
        for above in [[region.certificate(), other.clone()], [other.clone(), region.certificate()]]
        {
            let shows = shows.showing([vec![own.clone()], above.to_vec()].concat());
            assert_eq!(verdict(&tls, &shows).await.err(), refused);
        }
    }
}

/// The peer chooses what it shows beside its own certificate.
#[tokio::test]
async fn a_revoked_peer_hides_it_by_nothing_it_shows() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let shows = region.issue(&Holder::of(&[BOX]));
    let lists = vec![world.customers.revoked(&[], DUE), region.revoked(&[shows.serial()], DUE)];
    let tls = Tls::new(&checking(&world, &[&region], lists).await, clock()).expect("serves");
    let expired = |name: &str| {
        let dates = (NOW - 90 * DAY, NOW - DAY);
        let past = Holder { common_name: name.to_string(), dates, ..Holder::of(&[]) };
        TestAuthority::new("another root").issue(&past).chain.remove(0)
    };
    for name in ["customers", "region"] {
        for at in [1, 2] {
            let mut chain = shows.chain.clone();
            chain.insert(at, expired(name));
            let refused = verdict(&tls, &shows.showing(chain)).await;
            assert_eq!(refused, Err(Insecure::Revoked), "an expired {name} at {at}");
        }
    }
}

/// To accept those of whom nothing is told accepts nobody known to be revoked.
#[tokio::test(start_paused = true)]
async fn a_late_list_still_tells_who_was_revoked() {
    let world = World::new();
    let (sound, revoked) = (world.a_box(), world.a_box());
    let lists = vec![world.customers.revoked(&[revoked.serial()], NOW + 600)];
    let mut settings = checking(&world, &[], lists).await;
    let strict = Tls::new(&settings, clock()).expect("serves");
    settings.unknown_revocation_accepted = true;
    let lax = Tls::new(&settings, clock()).expect("serves");
    let mut open = met(&strict, at(7), HERE, client(&sound)).await.0.expect("secured").unfit;
    assert!(timeout(Duration::from_secs(7_200), &mut open).await.is_err(), "it ends no connection");
    assert_eq!(verdict(&strict, &sound).await, Err(Insecure::RevocationUnknown));
    assert_eq!(verdict(&lax, &sound).await.as_deref(), Ok(BOX));
    for tls in [strict, lax] {
        assert_eq!(verdict(&tls, &revoked).await, Err(Insecure::Revoked));
    }
}

/// A check of the operator's own, which answers `says`, or fails.
struct Own {
    says: watch::Sender<u64>,
    asked: AtomicUsize,
}

const FAILS: u64 = 9;

impl RevocationCheck for Own {
    fn check(&self, authorities: &[&str]) -> Result<(), String> {
        let is_known = authorities.contains(&"customers");
        is_known.then_some(()).ok_or_else(|| "it is set for the customers".to_string())
    }

    fn status(&self, path: &VerifiedPath<'_>, _: UnixTime) -> Revocation {
        self.asked.fetch_add(1, Ordering::Relaxed);
        assert_eq!(path.authority, "customers");
        let read: Vec<_> =
            path.certificates.iter().map(|der| EndEntityCert::try_from(der).unwrap()).collect();
        let subjects = read.iter().skip(1).map(|one| one.subject());
        let above: Vec<_> = subjects.chain([&*path.anchor.subject]).collect();
        assert_eq!(read.iter().map(|one| one.issuer()).collect::<Vec<_>>(), above);
        assert_eq!(read.len(), 3);
        match *self.says.borrow() {
            0 => Revocation::Clear,
            1 => Revocation::Unknown,
            FAILS => panic_any("a fault in the check"),
            _ => Revocation::Revoked,
        }
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.says.subscribe()
    }
}

#[tokio::test(start_paused = true)]
async fn an_operators_own_check_decides_and_is_asked_only_as_it_may_answer_otherwise() {
    let world = World::new();
    let own = Arc::new(Own { says: watch::Sender::new(0), asked: AtomicUsize::new(0) });
    let settings = TlsSettings { revocation: Some(own.clone()), ..world.settings() };
    let tls = Tls::new(&settings, clock()).expect("serves");
    let town = world.customers.subordinate("region").subordinate("town");
    let shows = town.issue(&Holder::of(&[BOX]));
    let mut open = met(&tls, at(7), HERE, client(&shows)).await.0.expect("secured").unfit;
    let once = own.asked.load(Ordering::Relaxed);
    assert!(timeout(Duration::from_secs(7_200), &mut open).await.is_err());
    assert_eq!(own.asked.load(Ordering::Relaxed), once, "an open connection asks nothing");
    tls.replace(&settings).expect("serves");
    assert!(timeout(Duration::from_secs(7_200), &mut open).await.is_err());
    assert_eq!(own.asked.load(Ordering::Relaxed), once + 1, "but once under new settings");

    for says in [1, FAILS] {
        own.says.send_replace(says);
        assert!(timeout(Duration::from_secs(20), &mut open).await.is_err(), "{says}");
        assert_eq!(verdict(&tls, &shows).await, Err(Insecure::RevocationUnknown), "{says}");
    }
    own.says.send_replace(2);
    assert!(timeout(Duration::from_secs(6), &mut open).await.is_ok(), "cut at once");
    assert_eq!(verdict(&tls, &shows).await, Err(Insecure::Revoked));
}

#[tokio::test]
async fn a_check_set_for_an_authority_not_trusted_is_refused() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let refused = |settings: TlsSettings| Tls::new(&settings, clock()).err().map(|e| e.to_string());
    for (labels, why) in [
        (vec!["customer"], Some("no authority")),
        (vec!["customers", "customers"], Some("two sources")),
        (vec!["customers", "carriers"], None),
    ] {
        let signers = [&world.customers];
        let of = |label| (label, &signers[..], Lists::new());
        let sources = labels.into_iter().map(of).collect();
        let destinations = vec![Destination { ..trunk(&carriers) }];
        let revocation = Some(kept(sources).await);
        let told = refused(TlsSettings { revocation, destinations, ..world.settings() });
        assert_eq!(told.is_some(), why.is_some());
        assert!(told.unwrap_or_default().contains(why.unwrap_or_default()));
    }
}

/// To have no list is a fault of this side: a peer told its authority is unknown
/// would look for one of its own.
#[tokio::test]
async fn a_peer_refused_for_want_of_a_list_is_not_told_its_authority_is_unknown() {
    let world = World::new();
    let tls = Tls::new(&checking(&world, &[], Lists::new()).await, clock()).expect("serves");
    let shows = world.a_box();
    let config = client_with(Some(shown(&shows, &shows)), V12);
    let (refused, client) = met(&tls, at(7), HERE, config).await;
    assert_eq!(refused.err(), Some(Insecure::RevocationUnknown));
    let told = client.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(told.contains("alert") && !told.contains("UnknownCA"), "{told}");
}

#[tokio::test]
async fn an_authority_revoked_midway_vouches_for_nobody() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let town = region.subordinate("town");
    let shows = town.issue(&Holder::of(&[BOX]));
    let (root, of_town) = (world.customers.revoked(&[], DUE), town.revoked(&[], DUE));
    for (revoked, refused) in [(vec![], None), (vec![town.serial()], Some(Insecure::Revoked))] {
        let lists = vec![root.clone(), region.revoked(&revoked, DUE), of_town.clone()];
        let settings = checking(&world, &[&region, &town], lists).await;
        let tls = Tls::new(&settings, clock()).expect("serves");
        assert_eq!(verdict(&tls, &shows).await.err(), refused);
    }
}

/// A customer that connects, against the carrier this side dials.
#[tokio::test(start_paused = true)]
async fn a_customer_revokes_no_server_dialled() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let namesake = world.customers.subordinate("carriers");
    let shows = carriers.issue(&Holder::of(&[TRUNK]));
    let settings = |revocation| TlsSettings {
        destinations: vec![trunk(&carriers)],
        revocation,
        ..world.settings()
    };
    let tls = Tls::new(&settings(None), clock()).expect("serves");
    let mut open = dialled(&tls, 5, server(&shows, &shows, V13)).await.0.expect("secured").unfit;
    let of_customers =
        vec![world.customers.revoked(&[], DUE), namesake.revoked(&[shows.serial()], DUE)];
    let of_carriers = vec![carriers.revoked(&[], DUE)];
    let revocation = kept(vec![
        ("customers", &[&world.customers, &namesake], of_customers),
        ("carriers", &[&carriers], of_carriers),
    ])
    .await;
    tls.replace(&settings(Some(revocation))).expect("serves");
    assert!(timeout(Duration::from_secs(20), &mut open).await.is_err());
    assert!(dialled(&tls, 5, server(&shows, &shows, V13)).await.0.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_check_set_while_connections_are_open_judges_them_from_then_on() {
    let world = World::new();
    let own = Arc::new(Own { says: watch::Sender::new(0), asked: AtomicUsize::new(0) });
    let tls = world.tls();
    let town = world.customers.subordinate("region").subordinate("town");
    let shows = town.issue(&Holder::of(&[BOX]));
    let mut open = met(&tls, at(7), HERE, client(&shows)).await.0.expect("secured").unfit;
    tls.replace(&TlsSettings { revocation: Some(own.clone()), ..world.settings() })
        .expect("serves");
    assert!(timeout(Duration::from_secs(20), &mut open).await.is_err());
    own.says.send_replace(2);
    assert!(timeout(Duration::from_secs(6), &mut open).await.is_ok());
}
