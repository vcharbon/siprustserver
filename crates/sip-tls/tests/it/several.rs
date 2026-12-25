//! One authority signs several lists: whom any of them revokes is refused, what
//! ever the others say or fail to say.

use std::sync::Arc;
use std::time::Duration;

use sip_net::stream::Insecure;
use sip_tls::{ListedAuthority, Renewal, RevocationLists, Tls, TlsSettings};
use sip_tls_testkit::der::parts;
use sip_tls_testkit::{Covers, Holder, Issued, TestAuthority, DAY, NOW};
use tokio::time::{sleep, timeout};

use crate::renewal::{hours, lasting, Gives, Kept};
use crate::setup::*;

const LATER: i64 = NOW + 30 * DAY;
const ONE: Covers = Covers::Point("http://lists.example/one");
const OTHER: Covers = Covers::Point("http://lists.example/other");

/// `lists` given at first, or once `before` serves.
async fn both_ways(world: &World, before: &Lists, lists: Lists) -> [Kept; 2] {
    let at_once = Kept::of(world, Gives::These([before.clone(), lists.clone()].concat())).await;
    let later = Kept::of(world, Gives::These(before.clone())).await;
    later.give(Gives::These(lists));
    sleep(hours(25)).await;
    [at_once, later]
}

/// Who is on the way to the source gives an older list of another point, or the
/// source leaves one out.
#[tokio::test(start_paused = true)]
async fn a_list_of_one_point_hides_no_revocation_told_by_that_of_another() {
    let world = World::new();
    let ca = &world.customers;
    for points in [vec![], vec!["http://lists.example/one", "http://lists.example/other"]] {
        let points = points.into_iter().map(str::to_string).collect();
        let holder = Holder { points, ..Holder::of(&["a.boxes.example"]) };
        let (sound, revoked) = (ca.issue(&holder), ca.issue(&holder));
        let revoking = ca.listing(&[revoked.serial()], (NOW - 2 * DAY, LATER), ONE);
        for issued in [NOW - 9 * DAY, NOW - DAY] {
            let other = ca.listing(&[], (issued, LATER), OTHER);
            for kept in both_ways(&world, &vec![revoking.clone()], vec![other]).await {
                assert_eq!(verdict(&kept.tls, &revoked).await, Err(Insecure::Revoked));
                assert!(verdict(&kept.tls, &sound).await.is_ok());
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_list_of_authorities_alone_takes_the_place_of_none_that_covers_all() {
    let world = World::new();
    let ca = &world.customers;
    let (sound, revoked) = (world.a_box(), world.a_box());
    let all = ca.listing(&[revoked.serial()], (NOW - 2 * DAY, LATER), Covers::All);
    let authorities = Covers::Authorities("http://lists.example/authorities");
    let of_authorities = ca.listing(&[], (NOW - DAY, LATER), authorities);
    for kept in both_ways(&world, &vec![all], vec![of_authorities]).await {
        assert_eq!(verdict(&kept.tls, &revoked).await, Err(Insecure::Revoked));
        assert!(verdict(&kept.tls, &sound).await.is_ok());
    }
}

/// The library stops at a list signed by another key of its issuer. What the
/// lists after it tell counts all the same.
#[tokio::test(start_paused = true)]
async fn a_root_with_a_new_key_hides_no_revocation_told_below_it() {
    let world = World::new();
    let (old, new) = (TestAuthority::new("customers"), TestAuthority::new("customers"));
    let region = old.subordinate("region");
    let shows = region.issue(&Holder::of(&["a.boxes.example"]));
    let first = [lasting(&old, 30), lasting(&region, 30)].concat();
    for root in [&old, &new] {
        let kept =
            Kept::rooted(&world, &[&old, &new], &[&region], Gives::These(first.clone())).await;
        let mut open = met(&kept.tls, at(7), HERE, client(&shows)).await.0.expect("secured").unfit;
        let next = root.issued_at(&[], NOW - DAY, LATER);
        kept.give(Gives::These(vec![next, region.revoked(&[shows.serial()], NOW + 31 * DAY)]));
        assert!(timeout(hours(24) + Duration::from_secs(6), &mut open).await.is_ok(), "cut");
        for tls in [&kept.tls, &kept.lenient] {
            assert_eq!(verdict(tls, &shows).await, Err(Insecure::Revoked));
        }
    }
}

/// An authority's new key takes the place of the old one's list no more than
/// another authority would.
#[tokio::test(start_paused = true)]
async fn a_list_by_a_new_key_takes_the_place_of_none_by_the_old() {
    let world = World::new();
    let (old, new) = (TestAuthority::new("customers"), TestAuthority::new("customers"));
    let shows = old.issue(&Holder::of(&["a.boxes.example"]));
    let revoking = Gives::These(vec![old.revoked(&[shows.serial()], LATER)]);
    let kept = Kept::rooted(&world, &[&old, &new], &[], revoking).await;
    kept.give(Gives::These(vec![new.issued_at(&[], NOW - DAY, LATER)]));
    sleep(hours(25)).await;
    assert_eq!(verdict(&kept.lenient, &shows).await, Err(Insecure::Revoked));
}

/// One key is certified under two names, and each has a list of its own.
#[tokio::test(start_paused = true)]
async fn the_lists_of_two_names_of_one_key_are_two() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let as_area = region.also_under(&world.customers, "area");
    let shows = region.issue(&Holder::of(&["a.boxes.example"]));
    let area = parts(&parts(&as_area)[0])[5].clone();
    let newer = region.issued_at(&[], NOW - DAY, LATER);
    let of_area = region.rewriting(&newer, |fields| fields[2] = area);
    let revoking = region.revoked(&[shows.serial()], LATER);
    let lists = [lasting(&world.customers, 30), vec![revoking, of_area.into()]].concat();
    let source = Arc::new(lists);
    let under = vec![region.certificate(), as_area];
    let of = ListedAuthority::new(&trusted("customers", &world.customers), under, source);
    let lists = RevocationLists::keep(vec![of.expect("reads")], Renewal::default(), clock());
    lists.asked().await;
    assert_eq!(lists.held(), 3);
    let settings = TlsSettings { revocation: Some(lists), ..world.settings() };
    let tls = Tls::new(&settings, clock()).expect("serves");
    assert_eq!(verdict(&tls, &shows).await, Err(Insecure::Revoked));
}

/// Its issuer is certified under both keys of the root, and it shows either.
#[tokio::test(start_paused = true)]
async fn a_revoked_peer_chooses_no_path_that_hides_it() {
    let world = World::new();
    let (old, new) = (TestAuthority::new("customers"), TestAuthority::new("customers"));
    let region = new.subordinate("region");
    let shows = region.issue(&Holder::of(&["a.boxes.example"]));
    let lists = [lasting(&new, 30), vec![region.revoked(&[shows.serial()], LATER)]].concat();
    let kept = Kept::rooted(&world, &[&old, &new], &[&region], Gives::These(lists)).await;
    let under_old = vec![shows.chain[0].clone(), region.also_under(&old, "region")];
    for shows in [shows.showing(shows.chain.clone()), shows.showing(under_old)] {
        assert_eq!(verdict(&kept.lenient, &shows).await, Err(Insecure::Revoked));
    }
}

/// It serves for whom it revokes, beside an older one that is in date.
#[tokio::test(start_paused = true)]
async fn a_newer_list_that_is_late_still_tells_who_was_revoked() {
    let world = World::new();
    let (sound, revoked) = (world.a_box(), world.a_box());
    let older = world.customers.issued_at(&[], NOW - 9 * DAY, LATER);
    let newer = world.customers.issued_at(&[revoked.serial()], NOW - 2 * DAY, NOW - 60);
    for kept in both_ways(&world, &vec![older], vec![newer]).await {
        assert_eq!(verdict(&kept.tls, &revoked).await, Err(Insecure::Revoked));
        assert!(verdict(&kept.tls, &sound).await.is_ok());
    }
}

fn point(n: usize) -> Covers {
    Covers::Point(format!("http://lists.example/{n}").leak())
}

/// An authority that names a new point each day never has its lists replaced: those
/// out of date make way, whatever they tell.
#[tokio::test(start_paused = true)]
async fn no_more_than_so_many_lists_are_kept_and_those_in_date_first() {
    let world = World::new();
    let ca = &world.customers;
    let revoked = world.a_box();
    let revoking = ca.listing(&[revoked.serial()], (NOW - 9 * DAY, LATER), ONE);
    let late = (0..300).map(|n| ca.listing(&[], (NOW - 2 * DAY, NOW - DAY), point(n)));
    for kept in both_ways(&world, &late.collect(), vec![revoking]).await {
        assert_eq!(kept.lists.held(), 256);
        assert_eq!(verdict(&kept.tls, &revoked).await, Err(Insecure::Revoked));
    }
}

/// However many lists one authority signs, those of its neighbours and of the one
/// above it serve on, and so do its own first ones.
#[tokio::test(start_paused = true)]
async fn an_authority_with_too_many_lists_takes_the_place_of_no_list_held() {
    let world = World::new();
    let ca = &world.customers;
    let (region, neighbour) = (ca.subordinate("region"), ca.subordinate("neighbour"));
    let holder = Holder::of(&["a.boxes.example"]);
    let (of_root, of_neighbour) = (world.a_box(), neighbour.issue(&holder));
    let of_region = region.issue(&holder);
    let of = |ca: &TestAuthority, one: &Issued| {
        ca.listing(&[one.serial()], (NOW - 3 * DAY, LATER), point(1_000))
    };
    let first = vec![of(ca, &of_root), of(&neighbour, &of_neighbour), of(&region, &of_region)];
    let kept = Kept::with(&world, &[&region, &neighbour], Gives::These(first)).await;
    let flood = (0..300).map(|n| region.listing(&[], (NOW - DAY, LATER), point(n))).collect();
    kept.give(Gives::These(flood));
    sleep(hours(25)).await;
    assert_eq!(kept.lists.held(), 256 + 2);
    for revoked in [&of_root, &of_neighbour, &of_region] {
        assert_eq!(verdict(&kept.tls, revoked).await, Err(Insecure::Revoked));
    }
    kept.give(Gives::These(vec![region.listing(&[], (NOW, LATER), point(1_000))]));
    sleep(hours(25)).await;
    assert_eq!(kept.lists.held(), 256 + 2, "issued again, it takes its own place");
    assert_eq!(verdict(&kept.lenient, &of_region).await.err(), None);
}

/// An authority that rounds its dates issues two lists in one second.
#[tokio::test(start_paused = true)]
async fn of_two_lists_of_one_date_none_hides_whom_the_other_revokes() {
    let world = World::new();
    let revoked = world.a_box();
    let list = |serials: &[_]| world.customers.issued_at(serials, NOW - DAY, LATER);
    let (before, revoking) = (list(&[]), list(&[revoked.serial()]));
    for (first, next) in [(&before, &revoking), (&revoking, &before)] {
        for kept in both_ways(&world, &vec![first.clone()], vec![next.clone()]).await {
            assert_eq!(verdict(&kept.tls, &revoked).await, Err(Insecure::Revoked));
        }
    }
}

/// The new key of a root is certified by the old: one name issued both the link and
/// the peer, and the list of each key tells of one of them.
#[tokio::test(start_paused = true)]
async fn a_peer_under_a_link_certificate_is_revoked_by_the_new_key() {
    let world = World::new();
    let (old, new) = (TestAuthority::new("customers"), TestAuthority::new("customers"));
    let link = old.also_vouching(&new, "customers", (NOW - 30 * DAY, LATER));
    let issued = new.issue(&Holder::of(&["a.boxes.example"]));
    let shows = issued.showing(vec![issued.chain[0].clone(), link]);
    let first = [lasting(&old, 30), lasting(&new, 30)].concat();
    let kept = Kept::rooted(&world, &[&old], &[&new], Gives::These(first)).await;
    let mut open = met(&kept.lenient, at(7), HERE, client(&shows)).await.0.expect("secured").unfit;
    kept.give(Gives::These(vec![new.issued_at(&[issued.serial()], NOW - DAY, LATER)]));
    assert!(timeout(hours(25), &mut open).await.is_ok(), "cut");
    for tls in [&kept.tls, &kept.lenient] {
        assert_eq!(verdict(tls, &shows).await, Err(Insecure::Revoked));
    }
}

/// Both keys of an authority are trusted while its customers change certificates.
#[tokio::test(start_paused = true)]
async fn the_lists_of_two_keys_of_one_authority_clear_the_peers_of_each() {
    let world = World::new();
    let (old, new) = (TestAuthority::new("customers"), TestAuthority::new("customers"));
    let lists = vec![old.revoked(&[], LATER), new.issued_at(&[], NOW - DAY, LATER)];
    let kept = Kept::rooted(&world, &[&old, &new], &[], Gives::These(lists)).await;
    for authority in [&old, &new] {
        let shows = authority.issue(&Holder::of(&["a.boxes.example"]));
        assert!(verdict(&kept.tls, &shows).await.is_ok());
    }
}

/// The library would read none of it, and it would take the place of one it reads.
#[tokio::test(start_paused = true)]
async fn a_list_signed_as_the_library_reads_none_is_not_taken() {
    const ECDSA_WITH_SHA1: &[u8] = &[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 1];
    const ECDSA_WITH_SHA384_NULL: &[u8] = &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3, 5, 0];
    let world = World::new();
    let (sound, revoked) = (world.a_box(), world.a_box());
    let revoking = world.customers.issued_at(&[revoked.serial()], NOW - 2 * DAY, LATER);
    let newer = world.customers.issued_at(&[revoked.serial()], NOW - DAY, LATER);
    for stated in [ECDSA_WITH_SHA1, ECDSA_WITH_SHA384_NULL] {
        let unread = world.customers.misstating(&newer, stated);
        for kept in both_ways(&world, &vec![revoking.clone()], vec![unread.into()]).await {
            assert_eq!(kept.lists.held(), 1);
            assert_eq!(verdict(&kept.tls, &revoked).await, Err(Insecure::Revoked));
            assert!(verdict(&kept.tls, &sound).await.is_ok());
        }
    }
}

/// An authority under the customers' is trusted for a site by itself, and nobody
/// set lists for it there.
#[tokio::test(start_paused = true)]
async fn a_list_revokes_by_whatever_label_its_authority_is_trusted() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let holder = Holder::of(&["a.site.example"]);
    let (sound, revoked) = (region.issue(&holder), region.issue(&holder));
    let lists =
        [lasting(&world.customers, 30), vec![region.revoked(&[revoked.serial()], LATER)]].concat();
    let of = [&world.customers, &region];
    let lists = vec![("customers", &of[..], lists)];
    let settings = TlsSettings {
        authorities: vec![trusted("customers", &world.customers), trusted("site", &region)],
        policy: peers(&[("*.boxes.example", "customers"), ("*.site.example", "site")]),
        revocation: Some(kept(lists).await),
        ..world.settings()
    };
    let tls = Tls::new(&settings, clock()).expect("serves");
    assert_eq!(verdict(&tls, &revoked).await, Err(Insecure::Revoked));
    assert!(verdict(&tls, &sound).await.is_ok());
}

/// The one read first goes out of date while its source fails.
#[tokio::test(start_paused = true)]
async fn a_list_in_date_clears_a_peer_whatever_was_in_date_when_it_came() {
    let world = World::new();
    let ca = &world.customers;
    let sooner = ca.listing(&[], (NOW - DAY, NOW + DAY), ONE);
    let later = ca.listing(&[], (NOW - 2 * DAY, LATER), OTHER);
    let kept = Kept::of(&world, Gives::These(vec![sooner, later])).await;
    kept.give(Gives::Fails);
    sleep(hours(30)).await;
    assert!(verdict(&kept.tls, &world.a_box()).await.is_ok());
}

/// Nobody asked for the revocations of that authority.
#[tokio::test(start_paused = true)]
async fn an_authority_no_lists_are_kept_for_is_told_of_by_none() {
    let (world, others) = (World::new(), TestAuthority::new("others"));
    let of = [&world.customers];
    let lists = vec![("customers", &of[..], lasting(&world.customers, 30))];
    let settings = TlsSettings {
        authorities: vec![trusted("customers", &world.customers), trusted("others", &others)],
        policy: peers(&[("*.boxes.example", "customers"), ("*.others.example", "others")]),
        revocation: Some(kept(lists).await),
        ..world.settings()
    };
    let tls = Tls::new(&settings, clock()).expect("serves");
    let shows = others.issue(&Holder::of(&["a.others.example"]));
    assert!(verdict(&tls, &shows).await.is_ok());
}

/// Two labels state one authority, and the source of one has an older list of it.
#[tokio::test(start_paused = true)]
async fn a_list_issued_again_takes_its_place_under_every_label() {
    let (world, partner) = (World::new(), TestAuthority::new("partner"));
    let region = world.customers.subordinate("region");
    let shows = region.issue(&Holder::of(&["a.boxes.example"]));
    let suspending = region.issued_at(&[shows.serial()], NOW - 5 * DAY, LATER);
    let releasing = region.issued_at(&[], NOW - DAY, LATER);
    let (of_customers, of_partner) = ([&world.customers, &region], [&partner, &region]);
    for (lists, elsewhere) in [(releasing.clone(), suspending.clone()), (suspending, releasing)] {
        let revocation = kept(vec![
            ("customers", &of_customers[..], [lasting(&world.customers, 30), vec![lists]].concat()),
            ("partner", &of_partner[..], vec![elsewhere]),
        ]);
        let settings = TlsSettings {
            authorities: vec![trusted("customers", &world.customers), trusted("partner", &partner)],
            revocation: Some(revocation.await),
            ..world.settings()
        };
        let tls = Tls::new(&settings, clock()).expect("serves");
        assert!(verdict(&tls, &shows).await.is_ok());
    }
}
