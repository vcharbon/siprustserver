//! A certificate its authority revoked lets nobody in, and the check that tells
//! so is the operator's choice.

use std::panic::panic_any;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, ThreadId};
use std::time::Duration;

use rustls::pki_types::UnixTime;
use sip_net::stream::Insecure;
use sip_tls::{
    Authority, Destination, Revocation, RevocationCheck, SettingsRefused, Tls, TlsSettings,
    VerifiedPath,
};
use sip_tls_testkit::{Holder, Issued, TestAuthority, DAY, NOW};
use tokio::io::AsyncReadExt;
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

/// A list says nothing of what another authority issued, whatever its name. One that
/// certifies the public key of another is not trusted for it.
#[tokio::test(start_paused = true)]
async fn a_customer_revokes_nobody_of_another() {
    let (world, rival) = (World::new(), TestAuthority::new("rival"));
    let namesake = rival.subordinate("customers");
    let shows = world.customers.issue(&Holder::of(&["x.a.example"]));
    let certificates = vec![rival.certificate(), namesake.certificate()];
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
        let usurping = world.customers.also_under(&rival, "customers");
        let b = Authority::new("b", [certificates.clone(), vec![usurping]].concat());
        let authorities = vec![b.expect("reads"), trusted("a", &world.customers)];
        let refused = Tls::new(&TlsSettings { authorities, ..settings }, clock()).map(drop);
        assert!(matches!(refused, Err(SettingsRefused::SameAuthority(_))));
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

/// It is asked about once the handshake is over: the peer reads the end of the
/// connection, and no reason.
#[tokio::test]
async fn a_peer_refused_over_its_revocation_reads_no_byte() {
    let world = World::new();
    let shows = world.a_box();
    for (lists, why) in [
        (Lists::new(), Insecure::RevocationUnknown),
        (vec![world.customers.revoked(&[shows.serial()], DUE)], Insecure::Revoked),
    ] {
        let tls = Tls::new(&checking(&world, &[], lists).await, clock()).expect("serves");
        for versions in [V12, V13] {
            let config = client_with(Some(shown(&shows, &shows)), versions);
            let (refused, client) = met(&tls, at(7), HERE, config).await;
            assert_eq!(refused.err(), Some(why));
            let read = client.expect("a handshake").read(&mut [0; 1]).await;
            assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        }
    }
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

/// One that fails as it is asked where its changes are told cuts nobody, and lets
/// nobody in it could not be asked for later.
#[tokio::test(start_paused = true)]
async fn a_check_that_fails_to_tell_its_changes_cuts_nobody() {
    let world = World::new();
    let failing = Arc::new(AtomicBool::new(false));
    let own = Failing { failing: failing.clone(), changes: watch::Sender::new(0) };
    let own = Arc::new(own);
    let settings = TlsSettings { revocation: Some(own.clone()), ..world.settings() };
    let tls = Tls::new(&settings, clock()).expect("serves");
    let shows = world.a_box();
    let open = met(&tls, at(7), HERE, client(&shows)).await.0.expect("secured").unfit;
    failing.store(true, Ordering::Relaxed);
    own.changes.send_modify(|nth| *nth += 1);
    let told = tokio::spawn(timeout(Duration::from_secs(20), open)).await;
    assert!(told.expect("no panic").is_err(), "not cut");
    assert_eq!(verdict(&tls, &shows).await, Err(Insecure::Fault));
    assert!(matches!(tls.replace(&settings), Err(SettingsRefused::Revocation(_))));
}

/// Set while a connection is open, it fails once: what it tells later cuts all the
/// same.
#[tokio::test(start_paused = true)]
async fn a_check_that_failed_once_is_heard_again() {
    let world = World::new();
    let failing = Arc::new(AtomicBool::new(false));
    let own = Failing { failing: failing.clone(), changes: watch::Sender::new(0) };
    let own = Arc::new(own);
    let tls = world.tls();
    let mut open = met(&tls, at(7), HERE, client(&world.a_box())).await.0.expect("secured").unfit;
    tls.replace(&TlsSettings { revocation: Some(own.clone()), ..world.settings() })
        .expect("serves");
    failing.store(true, Ordering::Relaxed);
    assert!(timeout(Duration::from_secs(20), &mut open).await.is_err());
    failing.store(false, Ordering::Relaxed);
    assert!(timeout(Duration::from_secs(400), &mut open).await.is_err());
    own.changes.send_replace(REVOKES);
    assert!(timeout(Duration::from_secs(20), &mut open).await.is_ok(), "cut");
}

/// What tells [`Failing`] to revoke whoever it is asked about.
const REVOKES: u64 = 7;

/// A list changed for one customer has every open connection judged again: that
/// reads long lists, while calls go on.
#[tokio::test(start_paused = true)]
async fn open_connections_are_judged_again_off_the_listeners_threads() {
    let world = World::new();
    let own = Arc::new(Threads { changes: watch::Sender::new(0), asked_on: Mutex::default() });
    let settings = TlsSettings { revocation: Some(own.clone()), ..world.settings() };
    let tls = Tls::new(&settings, clock()).expect("serves");
    let mut open = met(&tls, at(7), HERE, client(&world.a_box())).await.0.expect("secured").unfit;
    own.changes.send_modify(|nth| *nth += 1);
    assert!(timeout(Duration::from_secs(20), &mut open).await.is_err());
    let asked_on = own.asked_on.lock().unwrap().clone();
    assert_eq!(asked_on.len(), 2);
    assert_ne!(asked_on[1], thread::current().id());
}

struct Threads {
    changes: watch::Sender<u64>,
    asked_on: Mutex<Vec<ThreadId>>,
}

impl RevocationCheck for Threads {
    fn check(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }

    fn status(&self, _: &VerifiedPath<'_>, _: UnixTime) -> Revocation {
        self.asked_on.lock().unwrap().push(thread::current().id());
        Revocation::Clear
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}

struct Failing {
    failing: Arc<AtomicBool>,
    changes: watch::Sender<u64>,
}

impl RevocationCheck for Failing {
    fn check(&self, _: &[&str]) -> Result<(), String> {
        assert!(!self.failing.load(Ordering::Relaxed), "a fault in the check");
        Ok(())
    }

    fn status(&self, _: &VerifiedPath<'_>, _: UnixTime) -> Revocation {
        if *self.changes.borrow() == REVOKES {
            Revocation::Revoked
        } else {
            Revocation::Clear
        }
    }

    fn changes(&self) -> watch::Receiver<u64> {
        assert!(!self.failing.load(Ordering::Relaxed), "a fault in the check");
        self.changes.subscribe()
    }
}

/// A stranger who replays the certificate of another costs no reading of a list,
/// and is not told whether it is revoked.
#[tokio::test(start_paused = true)]
async fn revocation_is_asked_only_of_who_proved_a_key() {
    let world = World::new();
    let own = Arc::new(Own { says: watch::Sender::new(2), asked: AtomicUsize::new(0) });
    let settings = TlsSettings { revocation: Some(own.clone()), ..world.settings() };
    let tls = Tls::new(&settings, clock()).expect("serves");
    let town = world.customers.subordinate("region").subordinate("town");
    let (shows, stranger) = (town.issue(&Holder::of(&[BOX])), TestAuthority::new("nobody"));
    let key = stranger.issue(&Holder::of(&["a.boxes.example"]));
    for versions in [V12, V13] {
        let (refused, _) =
            met(&tls, at(7), HERE, client_with(Some(shown(&shows, &key)), versions)).await;
        assert_eq!(refused.err(), Some(Insecure::KeyNotProven));
    }
    assert_eq!(own.asked.load(Ordering::Relaxed), 0);
    assert_eq!(verdict(&tls, &shows).await, Err(Insecure::Revoked));
    assert_eq!(own.asked.load(Ordering::Relaxed), 1, "once a connection");
}

/// One authority says the chain is out of date, another that it is revoked.
#[tokio::test(start_paused = true)]
async fn a_revocation_is_told_whatever_else_is_wrong() {
    let world = World::new();
    let (one, two) = (TestAuthority::new("one"), TestAuthority::new("two"));
    let region = two.subordinate("region");
    let shows = region.issue(&Holder::of(&["a.boxes.example"]));
    let past = one.also_vouching(&region, "region", (NOW - 9 * DAY, NOW - DAY));
    let shows = shows.showing([shows.chain.clone(), vec![past]].concat());
    let lists = [
        vec![two.revoked(&[], NOW + 9 * DAY)],
        vec![region.revoked(&[shows.serial()], NOW + 9 * DAY)],
    ]
    .concat();
    let revocation = Some(kept(vec![("two", &[&two, &region], lists)]).await);
    let (one, two) = (trusted("one", &one), trusted("two", &two));
    for authorities in [vec![one.clone(), two.clone()], vec![two, one]] {
        let settings = TlsSettings {
            authorities,
            policy: peers(&[("*.boxes.example", "two")]),
            revocation: revocation.clone(),
            ..world.settings()
        };
        let tls = Tls::new(&settings, clock()).expect("serves");
        assert_eq!(verdict(&tls, &shows).await, Err(Insecure::Revoked));
    }
}
