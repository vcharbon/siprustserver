//! The revocation lists are kept: their source is asked now and then, never for
//! a connection, and what it gives serves only where it is better than what
//! serves.

use std::future::pending;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sip_net::stream::Insecure;
use sip_tls::{
    Authority, ListSource, ListedAuthority, Renewal, RevocationCheck, RevocationLists, Tls,
    TlsSettings,
};
use sip_tls_testkit::{Holder, TestAuthority, DAY, NOW};
use tokio::time::{sleep, timeout, Instant};

use crate::setup::*;

/// What a source does when it is asked.
#[derive(Clone)]
pub enum Gives {
    These(Lists),
    Fails,
    Hangs,
    Panics,
}

/// A source that tells when it was asked.
pub struct Script {
    gives: Mutex<Gives>,
    asked: Mutex<Vec<Duration>>,
    since: Instant,
}

impl Script {
    fn give(&self, gives: Gives) {
        *self.gives.lock().unwrap() = gives;
    }
}

#[async_trait]
impl ListSource for Script {
    async fn lists(&self) -> Result<Lists, String> {
        self.asked.lock().unwrap().push(self.since.elapsed());
        let gives = self.gives.lock().unwrap().clone();
        match gives {
            Gives::These(lists) => Ok(lists),
            Gives::Fails => Err("no way there".to_string()),
            Gives::Hangs => pending().await,
            Gives::Panics => panic!("a fault in the source"),
        }
    }
}

pub struct Kept {
    source: Arc<Script>,
    pub lists: Arc<RevocationLists>,
    pub tls: Tls,
    /// The same settings, but who is not told of is accepted.
    pub lenient: Tls,
}

impl Kept {
    pub async fn of(world: &World, gives: Gives) -> Self {
        Self::with(world, &[], gives).await
    }

    /// Those `under` the customers sign lists too.
    pub async fn with(world: &World, under: &[&TestAuthority], gives: Gives) -> Self {
        Self::rooted(world, &[&world.customers], under, gives).await
    }

    /// The customers trusted by the certificates of `roots`.
    pub async fn rooted(
        world: &World,
        roots: &[&TestAuthority],
        under: &[&TestAuthority],
        gives: Gives,
    ) -> Self {
        let source = Arc::new(Script {
            gives: Mutex::new(gives),
            asked: Mutex::default(),
            since: Instant::now(),
        });
        let certificates = |of: &[&TestAuthority]| of.iter().map(|a| a.certificate()).collect();
        let authority = Authority::new("customers", certificates(roots)).expect("reads");
        let listed = ListedAuthority::new(&authority, certificates(under), source.clone());
        let listed = vec![listed.expect("reads")];
        let lists = RevocationLists::keep(listed, Renewal::default(), clock());
        lists.asked().await;
        let revocation: Option<Arc<dyn RevocationCheck>> = Some(lists.clone());
        let authorities = vec![authority];
        let settings = TlsSettings { authorities, revocation, ..world.settings() };
        let lenient = TlsSettings { unknown_revocation_accepted: true, ..settings.clone() };
        let serving = |settings| Tls::new(settings, clock()).expect("serves");
        Self { source, lists, tls: serving(&settings), lenient: serving(&lenient) }
    }

    pub fn give(&self, gives: Gives) {
        self.source.give(gives);
    }

    /// The minutes at which the source was asked since the last call.
    fn asked(&self) -> Vec<u64> {
        let asked = std::mem::take(&mut *self.source.asked.lock().unwrap());
        asked.iter().map(|at| at.as_secs() / 60).collect()
    }
}

pub fn hours(n: u64) -> Duration {
    Duration::from_secs(n * 3_600)
}

pub fn lasting(authority: &TestAuthority, days: i64) -> Lists {
    vec![authority.revoked(&[], NOW + days * DAY)]
}

#[tokio::test(start_paused = true)]
async fn a_source_is_asked_once_a_day_whoever_connects() {
    let world = World::new();
    let kept = Kept::of(&world, Gives::These(lasting(&world.customers, 30))).await;
    let shows = world.a_box();
    for _ in 0..20 {
        assert!(verdict(&kept.tls, &shows).await.is_ok());
    }
    sleep(hours(49)).await;
    assert_eq!(kept.asked(), [0, 24 * 60, 48 * 60]);
    let changes = kept.lists.changes();
    sleep(hours(49)).await;
    assert!(changes.has_changed().is_ok_and(|told| !told), "the same lists judge nobody again");
}

/// Lists that last less than a day are asked again half way to their end.
#[tokio::test(start_paused = true)]
async fn a_list_is_renewed_before_it_is_due() {
    let world = World::new();
    let kept = Kept::of(&world, Gives::These(lasting(&world.customers, 1))).await;
    sleep(hours(13)).await;
    assert_eq!(kept.asked(), [0, 12 * 60]);
}

#[tokio::test(start_paused = true)]
async fn the_lists_of_a_source_that_fails_serve_until_they_are_due() {
    let world = World::new();
    let shows = world.a_box();
    let forged = TestAuthority::new("customers");
    for gives in [
        Gives::Fails,
        Gives::Hangs,
        Gives::Panics,
        Gives::These(Vec::new()),
        Gives::These(vec![vec![1, 2, 3].into()]),
        Gives::These(vec![world.customers.revoked(&[], NOW - 60)]),
        Gives::These(vec![forged.issued_at(&[], NOW, NOW + 9 * DAY)]),
    ] {
        let kept = Kept::of(&world, Gives::These(lasting(&world.customers, 1))).await;
        kept.give(gives);
        sleep(hours(23)).await;
        assert!(kept.asked().len() > 3, "asked again and again");
        assert!(verdict(&kept.tls, &shows).await.is_ok());
        sleep(hours(2)).await;
        assert_eq!(verdict(&kept.tls, &shows).await, Err(Insecure::RevocationUnknown));
        kept.give(Gives::These(lasting(&world.customers, 9)));
        sleep(Duration::from_secs(400)).await;
        assert!(verdict(&kept.tls, &shows).await.is_ok(), "served again");
    }
}

/// A source out of reach as the listener starts lets nobody in unchecked.
#[tokio::test(start_paused = true)]
async fn until_a_source_gave_a_list_nobody_it_covers_is_let_in() {
    let world = World::new();
    let kept = Kept::of(&world, Gives::Fails).await;
    assert_eq!(verdict(&kept.tls, &world.a_box()).await, Err(Insecure::RevocationUnknown));
}

#[tokio::test(start_paused = true)]
async fn a_renewed_list_cuts_whom_it_revokes() {
    let world = World::new();
    let kept = Kept::of(&world, Gives::These(lasting(&world.customers, 1))).await;
    let shows = world.a_box();
    let mut open = met(&kept.tls, at(7), HERE, client(&shows)).await.0.expect("secured").unfit;
    kept.give(Gives::These(vec![world.customers.revoked(&[shows.serial()], NOW + 9 * DAY)]));
    assert!(timeout(hours(11), &mut open).await.is_err());
    assert!(timeout(hours(1) + Duration::from_secs(6), &mut open).await.is_ok());
    assert_eq!(verdict(&kept.tls, &shows).await, Err(Insecure::Revoked));
}

/// Lists are often fetched in clear: who is on the way may give an old one, that
/// does not name whom it hides yet.
#[tokio::test(start_paused = true)]
async fn a_list_older_than_the_one_that_serves_is_not_taken() {
    let world = World::new();
    let shows = world.a_box();
    let revoking = world.customers.revoked(&[shows.serial()], NOW + DAY);
    let older = world.customers.issued_at(&[], NOW - 9 * DAY, NOW + 9 * DAY);
    let ahead = world.customers.issued_at(&[], NOW + 2 * DAY, NOW + 9 * DAY);
    for replayed in [older, ahead] {
        let kept = Kept::of(&world, Gives::These(vec![revoking.clone()])).await;
        kept.give(Gives::These(vec![replayed]));
        sleep(hours(13)).await;
        assert_eq!(verdict(&kept.tls, &shows).await, Err(Insecure::Revoked));
    }
}

#[tokio::test(start_paused = true)]
async fn lists_nobody_uses_are_renewed_no_more() {
    let world = World::new();
    let kept = Kept::of(&world, Gives::These(lasting(&world.customers, 30))).await;
    let Kept { source, lists, tls, lenient } = kept;
    drop((lists, tls, lenient));
    sleep(hours(72)).await;
    assert_eq!(source.asked.lock().unwrap().len(), 1);
    assert_eq!(Arc::strong_count(&source), 1);
}

/// A list in fault holds back no revocation that comes with it, and takes nothing
/// from what it would have replaced.
#[tokio::test(start_paused = true)]
async fn each_list_of_a_batch_is_taken_by_itself() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let holder = Holder::of(&["a.boxes.example"]);
    let (sound, revoked) = (region.issue(&holder), region.issue(&holder));
    let both = [lasting(&world.customers, 9), lasting(&region, 9)].concat();
    let revoking = region.revoked(&[revoked.serial()], NOW + 9 * DAY);
    let late = world.customers.revoked(&[], NOW - 60);
    for beside in [vec![vec![1, 2, 3].into()], vec![late], Vec::new()] {
        let kept = Kept::with(&world, &[&region], Gives::These(both.clone())).await;
        assert!(verdict(&kept.tls, &revoked).await.is_ok());
        kept.give(Gives::These([beside, vec![revoking.clone()]].concat()));
        sleep(hours(25)).await;
        assert_eq!(verdict(&kept.tls, &revoked).await, Err(Insecure::Revoked));
        assert!(verdict(&kept.tls, &sound).await.is_ok());
    }
}

/// The TLS library reads the first list alone of those that cover a certificate.
#[tokio::test(start_paused = true)]
async fn the_newest_of_two_lists_of_one_issuer_serves() {
    let world = World::new();
    let shows = world.a_box();
    let older = world.customers.issued_at(&[], NOW - 3 * DAY, NOW + 9 * DAY);
    let newer = world.customers.issued_at(&[shows.serial()], NOW - DAY, NOW + 9 * DAY);
    for lists in [vec![older.clone(), newer.clone()], vec![newer, older]] {
        let kept = Kept::of(&world, Gives::These(lists)).await;
        assert_eq!(verdict(&kept.tls, &shows).await, Err(Insecure::Revoked));
    }
}

#[tokio::test(start_paused = true)]
async fn a_source_that_fails_is_never_asked_without_a_pause() {
    let world = World::new();
    let source = Arc::new(Script {
        gives: Mutex::new(Gives::Fails),
        asked: Mutex::default(),
        since: Instant::now(),
    });
    let renewal = Renewal { every: Duration::ZERO, retry: Duration::ZERO };
    let listed = vec![listed("customers", &[&world.customers], source.clone())];
    let lists = RevocationLists::keep(listed, renewal, clock());
    sleep(Duration::from_millis(9_500)).await;
    source.give(Gives::These(lasting(&world.customers, 1)));
    sleep(Duration::from_secs(10)).await;
    assert_eq!(source.asked.lock().unwrap().len(), 20);
    drop(lists);
}

/// Who is on the way to a source that fetches in clear hides no revocation, were
/// peers accepted of whom nothing is told.
#[tokio::test(start_paused = true)]
async fn a_forged_list_takes_the_place_of_none() {
    let world = World::new();
    let (sound, revoked) = (world.a_box(), world.a_box());
    let genuine = |days| world.customers.revoked(&[revoked.serial()], NOW + days * DAY);
    let forger = TestAuthority::new("customers");
    let kept = Kept::of(&world, Gives::These(vec![genuine(1)])).await;
    let settings = TlsSettings {
        revocation: Some(kept.lists.clone()),
        unknown_revocation_accepted: true,
        ..world.settings()
    };
    let lax = Tls::new(&settings, clock()).expect("serves");
    for lists in [
        vec![forger.issued_at(&[], NOW + DAY / 2, NOW + 9 * DAY)],
        vec![forger.issued_at(&[], NOW + DAY / 2, NOW + 9 * DAY), genuine(9)],
        vec![forger.issued_at(&[sound.serial()], NOW + DAY / 2, NOW + 9 * DAY)],
    ] {
        kept.give(Gives::These(lists));
        sleep(hours(13)).await;
        for tls in [&kept.tls, &lax] {
            assert_eq!(verdict(tls, &revoked).await, Err(Insecure::Revoked));
            assert!(verdict(tls, &sound).await.is_ok());
        }
    }
}

/// A listener that starts as its authority is late still knows who was revoked.
#[tokio::test(start_paused = true)]
async fn a_late_list_serves_where_none_in_date_does() {
    let world = World::new();
    let (sound, revoked) = (world.a_box(), world.a_box());
    let late = world.customers.issued_at(&[revoked.serial()], NOW - 9 * DAY, NOW - DAY);
    let kept = Kept::of(&world, Gives::These(vec![late.clone()])).await;
    assert_eq!(verdict(&kept.tls, &revoked).await, Err(Insecure::Revoked));
    assert_eq!(verdict(&kept.tls, &sound).await, Err(Insecure::RevocationUnknown));
    let newer_and_late = world.customers.issued_at(&[], NOW - DAY / 2, NOW - DAY / 4);
    kept.give(Gives::These([vec![late, newer_and_late], lasting(&world.customers, 9)].concat()));
    sleep(Duration::from_secs(301)).await;
    assert!(verdict(&kept.tls, &sound).await.is_ok());
}

/// A source that also gives what was superseded is in no fault.
#[tokio::test(start_paused = true)]
async fn a_list_left_for_a_newer_one_makes_no_source_asked_sooner() {
    let world = World::new();
    let older = world.customers.issued_at(&[], NOW - 9 * DAY, NOW + DAY / 4);
    let lists = [vec![older], lasting(&world.customers, 30)].concat();
    let kept = Kept::of(&world, Gives::These(lists)).await;
    sleep(hours(25)).await;
    assert_eq!(kept.asked(), [0, 24 * 60]);
}

/// Each authority under another tells of those it issued, and of no others: one a
/// customer runs for a site signs no list in the name of the root.
#[tokio::test(start_paused = true)]
async fn an_authority_signs_no_list_in_the_name_of_another() {
    let world = World::new();
    let region = world.customers.subordinate("region");
    let (sound, revoked) = (world.a_box(), world.a_box());
    let root = world.customers.revoked(&[revoked.serial()], NOW + DAY);
    let named = world.customers.issued_at(&[], NOW - DAY, NOW + 9 * DAY);
    let usurping = region.rewriting(&named, |_| {});
    let kept = Kept::with(&world, &[&region], Gives::These(vec![root])).await;
    kept.give(Gives::These(vec![usurping.into()]));
    sleep(hours(13)).await;
    assert_eq!(verdict(&kept.tls, &revoked).await, Err(Insecure::Revoked));
    assert!(verdict(&kept.tls, &sound).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_source_that_gave_a_list_in_fault_is_asked_again_soon() {
    let world = World::new();
    let lists = [vec![vec![1, 2, 3].into()], lasting(&world.customers, 30)].concat();
    let kept = Kept::of(&world, Gives::These(lists)).await;
    sleep(Duration::from_secs(301)).await;
    assert_eq!(kept.asked(), [0, 5]);
}
