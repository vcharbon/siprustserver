//! One authority signs several lists: whom any of them revokes is refused, what
//! ever the others say or fail to say.

use std::sync::Arc;
use std::time::Duration;

use sip_net::stream::Insecure;
use sip_tls::{ListedAuthority, Renewal, RevocationLists, Tls, TlsSettings};
use sip_tls_testkit::der::parts;
use sip_tls_testkit::{Covers, Holder, TestAuthority, DAY, NOW};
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

/// An authority that names a new point each day never has its lists replaced.
#[tokio::test(start_paused = true)]
async fn no_more_than_so_many_lists_are_kept_and_those_in_date_first() {
    let world = World::new();
    let ca = &world.customers;
    let revoked = world.a_box();
    let point = |n: usize| Covers::Point(format!("http://lists.example/{n}").leak());
    let revoking = ca.listing(&[revoked.serial()], (NOW - 9 * DAY, LATER), ONE);
    let late = (0..300).map(|n| ca.listing(&[], (NOW - 2 * DAY, NOW - DAY), point(n)));
    let lists = [late.collect(), vec![revoking.clone()]].concat();
    let kept = Kept::of(&world, Gives::These(lists)).await;
    assert_eq!(kept.lists.held(), 256);
    assert_eq!(verdict(&kept.tls, &revoked).await, Err(Insecure::Revoked));
}
