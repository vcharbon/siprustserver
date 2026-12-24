//! A certificate its authority revoked lets nobody in, whatever else its holder
//! shows and whichever list says so.

use std::time::Duration;

use rustls::pki_types::CertificateRevocationListDer;
use sip_net::stream::Insecure;
use sip_tls::{Authority, Destination, Tls, TlsSettings};
use sip_tls_testkit::{Holder, Issued, Only, Point, TestAuthority, DAY, NOW};
use tokio::time::timeout;

use crate::dialling::{dialled, server, trunk, TRUNK};
use crate::setup::*;

const DUE: i64 = NOW + DAY;
const LATE: i64 = NOW - 60;
const BOX: &str = "a.boxes.example";
const ONE: &str = "http://lists.example/1";
const TWO: &str = "http://lists.example/2";

type Lists = Vec<CertificateRevocationListDer<'static>>;

fn trusting(world: &World, authorities: Vec<Authority>) -> TlsSettings {
    TlsSettings { authorities, ..world.settings() }
}

fn serving(world: &World, authorities: Vec<Authority>) -> Tls {
    Tls::new(&trusting(world, authorities), clock()).expect("serves")
}

/// What a listener that trusts the customers with `lists` says of `shows`.
async fn judged(world: &World, lists: Lists, shows: &Issued) -> Result<String, Insecure> {
    let tls = serving(world, vec![listed("customers", &world.customers, &[], lists)]);
    verdict(&tls, shows).await
}

/// Whether the connection `shows` opened under the plain settings ends once
/// `authorities` are served.
async fn cut_by(world: &World, authorities: Vec<Authority>, shows: &Issued) -> bool {
    let tls = world.tls();
    let mut open = met(&tls, at(7), HERE, client(shows)).await.0.expect("secured").unfit;
    tls.replace(&trusting(world, authorities)).expect("serves");
    timeout(Duration::from_secs(7_200), &mut open).await.is_ok()
}

fn dialling(world: &World, authorities: Vec<Authority>, carriers: &TestAuthority) -> Tls {
    let destinations = vec![Destination { authorities, ..trunk(carriers) }];
    let settings = TlsSettings { destinations, ..world.settings() };
    Tls::new(&settings, clock()).expect("serves")
}

fn at_point(uri: &str) -> Point {
    Point { uri: uri.to_string(), ..Point::default() }
}

#[tokio::test(start_paused = true)]
async fn a_revocation_counts_whichever_of_several_lists_states_it() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    for points in [vec![], vec![at_point(TWO)]] {
        let shows = world.customers.issue(&Holder { points: points.clone(), ..Holder::of(&[BOX]) });
        let named = carriers.issue(&Holder { points, ..Holder::of(&[TRUNK]) });
        for (empty, revoking) in [
            (Some(ONE), Some(TWO)),
            (Some(TWO), Some(ONE)),
            (None, Some(TWO)),
            (Some(TWO), None),
            (None, None),
        ] {
            for order in [[0, 1], [1, 0]] {
                let lists = |by: &TestAuthority, serial| -> Lists {
                    let both =
                        [by.revoked_at(&[], DUE, empty), by.revoked_at(&[serial], DUE, revoking)];
                    order.iter().map(|nth: &usize| both[*nth].clone()).collect()
                };
                let what = format!("{empty:?}, {revoking:?} revoking, {order:?}");
                let of_customers = lists(&world.customers, shows.serial());
                let authority = listed("customers", &world.customers, &[], of_customers.clone());
                assert_eq!(
                    judged(&world, of_customers, &shows).await,
                    Err(Insecure::Revoked),
                    "{what}"
                );
                assert!(cut_by(&world, vec![authority], &shows).await, "{what}");
                let of_carriers = lists(&carriers, named.serial());
                let authorities = vec![listed("carriers", &carriers, &[], of_carriers)];
                let tls = dialling(&world, authorities, &carriers);
                let refused = dialled(&tls, 5, server(&named, &named, V13)).await.0.err();
                assert_eq!(refused, Some(Insecure::Revoked), "{what}, dialled");
            }
        }
    }
}

/// Two authorities vouch for one between them, and one takes it back.
#[tokio::test]
async fn a_revocation_by_one_authority_counts_whoever_else_vouches() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let region = world.customers.subordinate("region");
    let mut shows = region.issue(&Holder::of(&[BOX]));
    shows.chain.push(region.also_under(&carriers, "region"));
    for (serials, expected) in [(vec![], Ok(BOX)), (vec![region.serial()], Err(Insecure::Revoked))]
    {
        let list = world.customers.revoked(&serials, DUE);
        let lists = vec![list, region.revoked(&[], DUE)];
        let of_customers = listed("customers", &world.customers, &[&region], lists);
        for authorities in [
            vec![of_customers.clone(), trusted("carriers", &carriers)],
            vec![trusted("carriers", &carriers), of_customers],
        ] {
            let mut settings = trusting(&world, authorities);
            settings.policy = peers(&[(BOX, "carriers")]);
            let tls = Tls::new(&settings, clock()).expect("serves");
            let verdict = verdict(&tls, &shows).await;
            assert_eq!(verdict.as_deref().map_err(|why| *why), expected);
        }
    }
}

/// A certificate named as the authority `name`, its dates over.
fn expired(name: &str) -> rustls::pki_types::CertificateDer<'static> {
    let past = Holder {
        common_name: name.to_string(),
        dates: (NOW - 90 * DAY, NOW - DAY),
        ..Holder::of(&[])
    };
    TestAuthority::new("another root").issue(&past).chain.remove(0)
}

/// The peer chooses what it shows beside its own certificate.
#[tokio::test]
async fn a_revoked_peer_hides_it_by_nothing_it_shows() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    for name in [BOX, TRUNK] {
        let root = if name == BOX { &world.customers } else { &carriers };
        let region = root.subordinate("region");
        let shows = region.issue(&Holder::of(&[name]));
        let lists = vec![root.revoked(&[], DUE), region.revoked(&[shows.serial()], DUE)];
        let label = if name == BOX { "customers" } else { "carriers" };
        let authorities = vec![listed(label, root, &[&region], lists), trusted("region", &region)];
        let chain = shows.chain.clone();
        for (what, chain) in [
            ("all", chain.clone()),
            ("no intermediate", chain[..1].to_vec()),
            ("an expired root", [chain.clone(), vec![expired(label)]].concat()),
            ("an expired intermediate", [chain, vec![expired("region")]].concat()),
        ] {
            let shows = shows.showing(chain);
            let refused = if name == BOX {
                let mut settings = trusting(&world, authorities.clone());
                settings.policy = peers(&[(BOX, "region")]);
                verdict(&Tls::new(&settings, clock()).expect("serves"), &shows).await.err()
            } else {
                let tls = dialling(&world, authorities.clone(), &carriers);
                dialled(&tls, 5, server(&shows, &shows, V13)).await.0.err()
            };
            assert_eq!(refused, Some(Insecure::Revoked), "{name} shows {what}");
        }
    }
}

/// An authority is trusted for what it is stated for; whom its list names is
/// revoked everywhere.
#[tokio::test]
async fn a_list_stated_for_one_way_counts_for_the_other() {
    let world = World::new();
    let both = &world.customers;
    let (peer, named) = (world.a_box(), both.issue(&Holder::of(&[TRUNK])));
    let list = || vec![both.revoked(&[peer.serial(), named.serial()], DUE)];
    let with = |served: Authority, to: Authority| {
        let destinations = vec![Destination { authorities: vec![to], ..trunk(both) }];
        let settings = TlsSettings { destinations, ..trusting(&world, vec![served]) };
        Tls::new(&settings, clock()).expect("serves")
    };
    let (plain, listing) = (trusted("customers", both), listed("customers", both, &[], list()));
    for tls in [with(plain.clone(), listing.clone()), with(listing, plain)] {
        assert_eq!(verdict(&tls, &peer).await, Err(Insecure::Revoked));
        let refused = dialled(&tls, 5, server(&named, &named, V13)).await.0.err();
        assert_eq!(refused, Some(Insecure::Revoked));
    }
}

/// A peer need not show an authority this side already has.
#[tokio::test(start_paused = true)]
async fn an_authority_revoked_by_the_one_above_vouches_for_nobody() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let other = world.customers.issue(&Holder::of(&["b.boxes.example"]));
    let mut shows = region.issue(&Holder::of(&[BOX]));
    shows.chain.truncate(1);
    let list = |serials: &[_]| vec![world.customers.revoked(serials, DUE)];
    let authorities =
        |lists| vec![listed("customers", &world.customers, &[], lists), trusted("region", &region)];
    let settings = |lists| TlsSettings {
        policy: peers(&[(BOX, "region"), ("b.boxes.example", "customers")]),
        ..trusting(&world, authorities(lists))
    };
    let tls = Tls::new(&settings(list(&[])), clock()).expect("serves");
    let mut open = met(&tls, at(7), HERE, client(&shows)).await.0.expect("secured").unfit;
    tls.replace(&settings(list(&[region.serial()]))).expect("serves");
    assert!(timeout(Duration::from_secs(6), &mut open).await.is_ok(), "cut");
    assert_eq!(verdict(&tls, &shows).await, Err(Insecure::Untrusted));
    assert_eq!(verdict(&tls, &other).await.as_deref(), Ok("b.boxes.example"));
}

/// An old certificate beside its chain does not make a list nobody renewed end
/// a sound peer.
#[tokio::test(start_paused = true)]
async fn a_late_list_is_not_taken_for_the_dates_of_what_a_peer_shows() {
    let world = World::new();
    let mut shows = world.a_box();
    shows.chain.push(expired("customers"));
    let late = || vec![world.customers.revoked(&[], LATE)];
    assert_eq!(judged(&world, late(), &shows).await, Err(Insecure::RevocationUnknown));
    let authority = listed("customers", &world.customers, &[], late());
    assert!(!cut_by(&world, vec![authority], &shows).await);
}

/// An authority that takes a new key signs one list for all it issued.
#[tokio::test]
async fn an_authority_that_changed_its_key_is_one_authority() {
    let world = World::new();
    let renewed = TestAuthority::new("customers");
    let (of_old, of_new) = (world.a_box(), renewed.issue(&Holder::of(&[BOX])));
    let revoked = world.a_box();
    let both = || {
        let certificates = vec![world.customers.certificate(), renewed.certificate()];
        Authority::new("customers", certificates).expect("reads")
    };
    let by_new = || renewed.revoked(&[revoked.serial()], DUE);
    for lists in [vec![by_new()], vec![world.customers.revoked(&[], DUE), by_new()]] {
        let authority = both().with_revocation_lists(Vec::new(), lists).expect("loads");
        let tls = serving(&world, vec![authority]);
        for sound in [&of_old, &of_new] {
            assert_eq!(verdict(&tls, sound).await.as_deref(), Ok(BOX));
        }
        assert_eq!(verdict(&tls, &revoked).await, Err(Insecure::Revoked));
    }

    let (old, new) = (world.customers.subordinate("region"), world.customers.subordinate("region"));
    let (sound, gone) = (new.issue(&Holder::of(&[BOX])), old.issue(&Holder::of(&[BOX])));
    let lists = vec![world.customers.revoked(&[], DUE), new.revoked(&[gone.serial()], DUE)];
    let authority = listed("customers", &world.customers, &[&old, &new], lists);
    let tls = serving(&world, vec![authority]);
    assert_eq!(verdict(&tls, &sound).await.as_deref(), Ok(BOX));
    assert_eq!(verdict(&tls, &gone).await, Err(Insecure::Revoked));
}

/// Two customers may call their authorities the same.
#[tokio::test(start_paused = true)]
async fn two_authorities_of_one_name_stay_apart() {
    let world = World::new();
    let namesake = TestAuthority::new("customers");
    let issued = |by: &TestAuthority, name: &str| by.issue(&Holder::of(&[name]));
    let settings = |revoked: &[_]| {
        let (one, two) = (world.customers.revoked(revoked, DUE), namesake.revoked(&[], DUE));
        let authorities = vec![
            listed("a", &world.customers, &[], vec![one]),
            listed("b", &namesake, &[], vec![two]),
        ];
        let policy = peers(&[("*.a.example", "a"), ("*.b.example", "b")]);
        TlsSettings { policy, ..trusting(&world, authorities) }
    };
    let tls = Tls::new(&settings(&[]), clock()).expect("serves");
    for (by, name, expected) in [
        (&world.customers, "x.a.example", Ok("x.a.example")),
        (&namesake, "x.b.example", Ok("x.b.example")),
        (&world.customers, "x.b.example", Err(Insecure::Unnamed)),
        (&namesake, "x.a.example", Err(Insecure::Unnamed)),
    ] {
        let verdict = verdict(&tls, &issued(by, name)).await;
        assert_eq!(verdict.as_deref().map_err(|why| *why), expected);
    }

    let shows = issued(&namesake, "x.b.example");
    let mut open = met(&tls, at(7), HERE, client(&shows)).await.0.expect("secured").unfit;
    tls.replace(&settings(&[shows.serial()])).expect("serves");
    assert_eq!(verdict(&tls, &shows).await, Err(Insecure::RevocationUnknown), "named by another");
    assert!(timeout(Duration::from_secs(7_200), &mut open).await.is_err(), "not cut for it");
}

/// Of a list for some certificates alone, one it is not for learns nothing.
#[tokio::test]
async fn a_list_covers_the_certificates_it_is_for() {
    let world = World::new();
    let stating =
        |points: Vec<Point>| world.customers.issue(&Holder { points, ..Holder::of(&[BOX]) });
    let of_some = Point { of_some_reasons: true, ..at_point(ONE) };
    let of_another = Point { of_another_issuer: true, ..at_point(ONE) };
    for (what, points, only, covered) in [
        ("its point", vec![at_point(ONE)], None, true),
        ("one of its points", vec![at_point(TWO), at_point(ONE)], None, true),
        ("another point", vec![at_point(TWO)], None, false),
        ("no point", vec![], None, false),
        ("its point, of some reasons", vec![of_some], None, false),
        ("its point, of another issuer", vec![of_another], None, false),
        ("its point, of holders", vec![at_point(ONE)], Some(Only::UserCertsOnly), true),
        ("its point, of authorities", vec![at_point(ONE)], Some(Only::CaCertsOnly), false),
    ] {
        let list = world.customers.revoked_among(&[], DUE, Some((ONE, only)));
        let verdict = judged(&world, vec![list], &stating(points)).await;
        let expected = if covered { Ok(BOX) } else { Err(Insecure::RevocationUnknown) };
        assert_eq!(verdict.as_deref().map_err(|why| *why), expected, "{what}");
    }

    let region = world.customers.subordinate_at("region", ONE);
    let shows = region.issue(&Holder::of(&[BOX]));
    for (only, covered) in [(Only::UserCertsOnly, false), (Only::CaCertsOnly, true)] {
        let of_root = world.customers.revoked_among(&[], DUE, Some((ONE, Some(only))));
        let lists = vec![of_root, region.revoked(&[], DUE)];
        let tls = serving(&world, vec![listed("customers", &world.customers, &[&region], lists)]);
        assert_eq!(verdict(&tls, &shows).await.is_ok(), covered, "its authority, {covered}");
    }
}
