//! The revocation lists are kept: their source is asked now and then, never for
//! a connection, and what it gives serves only where it is better than what
//! serves.

use std::future::pending;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sip_net::stream::Insecure;
use sip_tls::{ListSource, Renewal, RevocationLists, Tls, TlsSettings};
use sip_tls_testkit::{Holder, TestAuthority, DAY, NOW};
use tokio::time::{sleep, timeout, Instant};

use crate::setup::*;

/// What a source does when it is asked.
#[derive(Clone)]
enum Gives {
    These(Lists),
    Fails,
    Hangs,
    Panics,
}

/// A source that tells when it was asked.
struct Script {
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

struct Kept {
    source: Arc<Script>,
    lists: Arc<RevocationLists>,
    tls: Tls,
}

impl Kept {
    async fn of(world: &World, gives: Gives) -> Self {
        let source = Arc::new(Script {
            gives: Mutex::new(gives),
            asked: Mutex::default(),
            since: Instant::now(),
        });
        let sources = vec![("customers".to_string(), source.clone() as Arc<dyn ListSource>)];
        let lists = RevocationLists::keep(sources, Renewal::default(), clock());
        lists.asked().await;
        let settings = TlsSettings { revocation: Some(lists.clone()), ..world.settings() };
        Self { source, lists, tls: Tls::new(&settings, clock()).expect("serves") }
    }

    fn give(&self, gives: Gives) {
        self.source.give(gives);
    }

    /// The minutes at which the source was asked since the last call.
    fn asked(&self) -> Vec<u64> {
        let asked = std::mem::take(&mut *self.source.asked.lock().unwrap());
        asked.iter().map(|at| at.as_secs() / 60).collect()
    }
}

fn hours(n: u64) -> Duration {
    Duration::from_secs(n * 3_600)
}

fn lasting(authority: &TestAuthority, days: i64) -> Lists {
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
    for gives in [
        Gives::Fails,
        Gives::Hangs,
        Gives::Panics,
        Gives::These(Vec::new()),
        Gives::These(vec![vec![1, 2, 3].into()]),
        Gives::These(vec![world.customers.revoked(&[], NOW - 60)]),
    ] {
        let kept = Kept::of(&world, Gives::These(lasting(&world.customers, 1))).await;
        kept.give(gives);
        sleep(hours(23)).await;
        assert!(kept.asked().len() > 100, "asked again every few minutes");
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
    let Kept { source, lists, tls } = kept;
    drop((lists, tls));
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
        let kept = Kept::of(&world, Gives::These(both.clone())).await;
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
    let sources = vec![("customers".to_string(), source.clone() as Arc<dyn ListSource>)];
    let lists = RevocationLists::keep(sources, renewal, clock());
    sleep(Duration::from_millis(9_500)).await;
    source.give(Gives::These(lasting(&world.customers, 1)));
    sleep(Duration::from_secs(10)).await;
    assert_eq!(source.asked.lock().unwrap().len(), 20);
    drop(lists);
}
