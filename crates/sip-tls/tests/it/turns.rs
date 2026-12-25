//! Lists take a while to read: who reads long ones keeps nobody else waiting.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, ThreadId};
use std::time::Duration;

use rustls::pki_types::UnixTime;
use sip_net::stream::{Insecure, Unfit};
use sip_tls::{Destination, Revocation, RevocationCheck, Tls, TlsSettings, VerifiedPath};
use sip_tls_testkit::{Holder, TestAuthority, DAY, NOW};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::dialling::{dialled, server, trunk};
use crate::setup::*;

/// How long nothing happens before it is taken never to.
const QUIET: Duration = Duration::from_millis(150);

/// How long is waited for what must happen, on a box that is busy.
const LONG: Duration = Duration::from_secs(20);

/// A check that tells of whom it is asked, and does not answer while that authority
/// is held.
struct Slow {
    changes: watch::Sender<u64>,
    asked: mpsc::UnboundedSender<String>,
    held: Mutex<HashSet<String>>,
    freed: Condvar,
    /// Revokes everyone, once it failed so many times.
    revokes_after: Mutex<Option<u32>>,
    /// Fails to tell where its changes are told.
    is_deaf: AtomicBool,
    /// Where it was asked that.
    asked_on: Mutex<Vec<ThreadId>>,
}

impl Slow {
    fn hold(&self, labels: &[&str]) {
        *self.held.lock().unwrap() = labels.iter().map(|label| label.to_string()).collect();
        self.freed.notify_all();
    }
}

impl RevocationCheck for Slow {
    fn check(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }

    fn status(&self, path: &VerifiedPath<'_>, _: UnixTime) -> Revocation {
        let _ = self.asked.send(path.authority.to_string());
        let held = self.held.lock().unwrap();
        let is_held = |held: &mut HashSet<String>| held.contains(path.authority);
        drop(self.freed.wait_timeout_while(held, LONG, is_held));
        let mut revokes_after = self.revokes_after.lock().unwrap_or_else(PoisonError::into_inner);
        match revokes_after.as_mut() {
            None => Revocation::Clear,
            Some(0) => Revocation::Revoked,
            Some(faults) => {
                *faults -= 1;
                panic!("a fault of the check");
            }
        }
    }

    fn changes(&self) -> watch::Receiver<u64> {
        assert!(!self.is_deaf.load(Ordering::SeqCst), "a fault of the check");
        self.asked_on.lock().unwrap().push(thread::current().id());
        self.changes.subscribe()
    }
}

/// A listener for the customers of three authorities.
struct Three {
    world: World,
    others: [TestAuthority; 2],
    check: Arc<Slow>,
    asked: mpsc::UnboundedReceiver<String>,
    settings: TlsSettings,
    tls: Arc<Tls>,
}

const LABELS: [&str; 3] = ["customers", "second", "third"];

impl Three {
    fn new() -> Self {
        let (world, others) = (World::new(), ["second", "third"].map(TestAuthority::new));
        let (asking, asked) = mpsc::unbounded_channel();
        let check = Arc::new(Slow {
            changes: watch::Sender::new(0),
            asked: asking,
            held: Mutex::default(),
            freed: Condvar::new(),
            revokes_after: Mutex::default(),
            is_deaf: AtomicBool::new(false),
            asked_on: Mutex::default(),
        });
        let [second, third] = &others;
        let settings = TlsSettings {
            authorities: vec![
                trusted("customers", &world.customers),
                trusted("second", second),
                trusted("third", third),
            ],
            policy: peers(&[
                ("*.boxes.example", "customers"),
                ("*.second.example", "second"),
                ("*.third.example", "third"),
            ]),
            revocation: Some(check.clone()),
            judged_every: Duration::from_secs(1),
            ..world.settings()
        };
        let tls = Arc::new(Tls::new(&settings, clock()).expect("serves"));
        Self { world, others, check, asked, settings, tls }
    }

    fn holder(&self, label: &str) -> sip_tls_testkit::Issued {
        let [second, third] = &self.others;
        match label {
            "second" => second.issue(&Holder::of(&["a.second.example"])),
            "third" => third.issue(&Holder::of(&["a.third.example"])),
            _ => self.world.a_box(),
        }
    }

    /// The watch of a new connection of a customer of `label`.
    async fn open(&mut self, label: &str) -> Unfit {
        let shows = self.holder(label);
        let unfit = met(&self.tls, at(7), HERE, client(&shows)).await.0.expect("secured").unfit;
        assert_eq!(self.asked.recv().await.as_deref(), Some(label));
        unfit
    }

    /// Of whom the check is asked, `number` times and no more.
    async fn asked(&mut self, number: usize) -> Vec<String> {
        let mut asked = Vec::new();
        while asked.len() < number {
            let next = timeout(LONG, self.asked.recv()).await;
            asked.push(next.expect("it is asked").expect("it is there"));
        }
        assert!(timeout(QUIET, self.asked.recv()).await.is_err(), "asked more than {asked:?}");
        asked.sort();
        asked
    }

    /// A new connection of a customer of `label`, and whether it is let in.
    fn comes(&self, label: &str) -> JoinHandle<Result<(), Insecure>> {
        let (tls, shows) = (self.tls.clone(), self.holder(label));
        tokio::spawn(async move { verdict(&tls, &shows).await.map(drop) })
    }

    /// The settings that know no customer any more.
    fn dismissing(&self) -> TlsSettings {
        let policy = peers(&[("*.elsewhere.example", "customers")]);
        TlsSettings { policy, ..self.settings.clone() }
    }

    fn change(&self) {
        self.check.changes.send_modify(|nth| *nth += 1);
    }
}

/// Whoever else has long lists.
#[tokio::test]
async fn a_customer_with_long_lists_delays_no_revocation_of_another() {
    let mut three = Three::new();
    let mut open = Vec::new();
    for label in ["customers", "customers", "second", "second", "third"] {
        open.push(tokio::spawn(three.open(label).await));
    }
    three.check.hold(&["customers", "second"]);
    three.change();
    assert_eq!(three.asked(3).await, LABELS, "one of each at once");
    three.check.hold(&[]);
    assert_eq!(three.asked(2).await, ["customers", "second"]);
    assert!(open.iter().all(|unfit| !unfit.is_finished()));
}

/// What it began is not over as it closes.
#[tokio::test]
async fn a_connection_that_closes_while_it_is_judged_keeps_its_turn() {
    let mut three = Three::new();
    let mut open = Vec::new();
    for _ in 0..4 {
        open.push(tokio::spawn(three.open("customers").await));
    }
    three.check.hold(&["customers"]);
    three.change();
    three.asked(1).await;
    open.remove(0).abort();
    three.asked(0).await;
    three.check.hold(&[]);
    three.asked(3).await;
}

/// Who it is needs no list: only its revocation waits.
#[tokio::test]
async fn a_peer_is_dismissed_whatever_its_turn() {
    let mut three = Three::new();
    let rarely = TlsSettings { judged_every: LONG * 9, ..three.settings.clone() };
    three.tls.replace(&rarely).expect("serves");
    let judged = tokio::spawn(three.open("customers").await);
    let waits = tokio::spawn(three.open("customers").await);
    three.check.hold(&["customers"]);
    three.change();
    three.asked(1).await;
    three.tls.replace(&three.dismissing()).expect("serves");
    for one in [judged, waits] {
        timeout(LONG / 2, one).await.expect("cut").expect("no panic");
    }
    three.check.hold(&[]);
}

#[tokio::test]
async fn a_certificate_ends_whatever_the_turn() {
    let mut three = Three::new();
    let _first = tokio::spawn(three.open("customers").await);
    let ends = Holder { dates: (NOW - DAY, NOW + 3), ..Holder::of(&["b.boxes.example"]) };
    let ends = three.world.customers.issue(&ends);
    let ending = met(&three.tls, at(7), HERE, client(&ends)).await.0.expect("secured").unfit;
    let ending = tokio::spawn(ending);
    three.asked(1).await;
    three.check.hold(&["customers"]);
    three.change();
    three.asked(1).await;
    timeout(LONG / 2, ending).await.expect("cut").expect("no panic");
    three.check.hold(&[]);
}

/// The settings it is let in by are those served as it is.
#[tokio::test]
async fn a_peer_dismissed_while_it_is_judged_is_not_let_in() {
    let mut three = Three::new();
    three.check.hold(&["customers"]);
    let comes = three.comes("customers");
    three.asked(1).await;
    three.tls.replace(&three.dismissing()).expect("serves");
    let refused = timeout(LONG / 2, comes).await.expect("told at once").expect("no panic");
    assert_eq!(refused, Err(Insecure::Unnamed));
    three.check.hold(&[]);
}

/// Settings read again from their files state each authority anew.
#[tokio::test]
async fn an_authority_stated_again_goes_on_with_its_turns() {
    let mut three = Three::new();
    let _open = tokio::spawn(three.open("customers").await);
    three.check.hold(&["customers"]);
    three.change();
    three.asked(1).await;
    let [second, third] = &three.others;
    let authorities = vec![
        trusted("customers", &three.world.customers),
        trusted("second", second),
        trusted("third", third),
    ];
    let again = TlsSettings { authorities, ..three.settings.clone() };
    three.tls.replace(&again).expect("serves");
    three.asked(0).await;
    three.check.hold(&[]);
    three.asked(1).await;
}

#[tokio::test]
async fn a_check_taken_away_or_replaced_holds_nobody() {
    for by_another in [false, true] {
        let mut three = Three::new();
        three.check.hold(&["customers"]);
        let coming: Vec<_> = (0..3).map(|_| three.comes("customers")).collect();
        three.asked(2).await;
        let revocation = by_another.then(|| Three::new().check as Arc<dyn RevocationCheck>);
        let settings = TlsSettings { revocation, ..three.settings.clone() };
        three.tls.replace(&settings).expect("serves");
        for one in coming {
            let told = timeout(LONG / 2, one).await.expect("told").expect("no panic");
            assert_eq!(told, Ok(()));
        }
        three.check.hold(&[]);
    }
}

/// The listener's places are for the customers of all.
#[tokio::test]
async fn no_more_than_so_many_new_peers_of_one_authority_wait() {
    let mut three = Three::new();
    three.check.hold(&["customers"]);
    let mut coming: JoinSet<_> = JoinSet::new();
    for _ in 0..70 {
        let comes = three.comes("customers");
        coming.spawn(async move { comes.await.expect("no panic") });
    }
    three.asked(2).await;
    for _ in 0..4 {
        let refused = timeout(LONG / 2, coming.join_next()).await.expect("told at once");
        assert_eq!(refused.expect("one").expect("no panic"), Err(Insecure::Crowded));
    }
    assert!(timeout(QUIET, coming.join_next()).await.is_err(), "the others wait");
    three.check.hold(&[]);
    while let Some(one) = coming.join_next().await {
        assert_eq!(one.expect("no panic"), Ok(()));
    }
}

/// However many authorities there are, their checks leave half the places to others.
#[tokio::test]
async fn no_more_than_so_many_new_peers_of_all_authorities_wait() {
    let mut three = Three::new();
    three.check.hold(&LABELS);
    let mut coming: JoinSet<_> = JoinSet::new();
    for label in LABELS {
        for _ in 0..60 {
            let comes = three.comes(label);
            coming.spawn(async move { comes.await.expect("no panic") });
        }
    }
    three.asked(6).await;
    for _ in 0..180 - 6 - 128 {
        let refused = timeout(LONG / 2, coming.join_next()).await.expect("told at once");
        assert_eq!(refused.expect("one").expect("no panic"), Err(Insecure::Crowded));
    }
    assert!(timeout(QUIET, coming.join_next()).await.is_err(), "the others wait");
    three.check.hold(&[]);
    while let Some(one) = coming.join_next().await {
        assert_eq!(one.expect("no panic"), Ok(()));
    }
}

/// Whose own check is quick waits for nobody's, and this side's own connections wait
/// with those of their authority alone.
#[tokio::test]
async fn checks_that_never_answer_stop_neither_another_authority_nor_a_dial() {
    let mut three = Three::new();
    let to_third = Destination {
        authorities: vec![trusted("third", &three.others[1])],
        ..trunk(&three.world.ours)
    };
    let dialling = TlsSettings { destinations: vec![to_third], ..three.settings.clone() };
    three.tls.replace(&dialling).expect("serves");
    let shows = three.others[1].issue(&Holder::of(&[crate::dialling::TRUNK]));
    three.check.hold(&["customers", "second"]);
    let _stuck: Vec<_> = (0..132).map(|n| three.comes(LABELS[n % 2])).collect();
    three.asked(4).await;
    let third = three.comes("third");
    assert_eq!(timeout(LONG / 2, third).await.expect("at once").expect("no panic"), Ok(()));
    three.asked(1).await;

    three.check.hold(&LABELS);
    let _busy = [three.comes("third"), three.comes("third")];
    three.asked(2).await;
    let refused = three.comes("third");
    let refused = timeout(LONG / 2, refused).await.expect("at once").expect("no panic");
    assert_eq!(refused, Err(Insecure::Crowded));
    let tls = three.tls.clone();
    let server = server(&shows, &shows, &[&rustls::version::TLS13]);
    let dial = tokio::spawn(async move { dialled(&tls, 5, server).await.0.map(drop) });
    three.asked(0).await;
    assert!(!dial.is_finished(), "it waits");
    three.check.hold(&["customers", "second"]);
    assert_eq!(timeout(LONG / 2, dial).await.expect("its turn").expect("no panic"), Ok(()));
    three.check.hold(&[]);
}

/// It tells nothing as it fails, and is asked again though nothing changes.
#[tokio::test]
async fn a_revocation_the_check_failed_to_tell_is_told_later() {
    let mut three = Three::new();
    let open = tokio::spawn(three.open("customers").await);
    *three.check.revokes_after.lock().unwrap() = Some(1);
    three.change();
    three.asked(2).await;
    timeout(LONG / 2, open).await.expect("cut").expect("no panic");
}

#[tokio::test]
async fn no_part_of_the_check_is_asked_on_the_runtime() {
    let mut three = Three::new();
    let _open = tokio::spawn(three.open("customers").await);
    three.change();
    three.asked(1).await;
    let asked_on = three.check.asked_on.lock().unwrap().clone();
    assert_eq!(asked_on.len(), 2);
    assert!(!asked_on.contains(&thread::current().id()));
}

/// No list tells of a peer that shows no certificate.
#[tokio::test]
async fn a_peer_without_a_certificate_needs_no_check() {
    let three = Three::new();
    let without_certificate = vec![(at(9).ip(), name("old"))];
    let settings = TlsSettings { without_certificate, ..three.settings.clone() };
    three.tls.replace(&settings).expect("serves");
    three.check.is_deaf.store(true, Ordering::SeqCst);
    assert!(met(&three.tls, at(9), HERE, client_with(None, V13)).await.0.is_ok());
}

/// A list renewed has all that are open judged again, and new ones wait 5 s at most.
#[tokio::test]
async fn a_new_peer_waits_for_no_open_connection_nor_for_another_customer() {
    let mut three = Three::new();
    let _open = tokio::spawn(three.open("customers").await);
    three.check.hold(&["customers"]);
    three.change();
    three.asked(1).await;
    let slow: Vec<_> = (0..3).map(|_| three.comes("customers")).collect();
    assert_eq!(three.asked(2).await, ["customers"; 2]);
    assert_eq!(three.comes("second").await.expect("no panic"), Ok(()));
    assert!(slow.iter().all(|one| !one.is_finished()));
    three.check.hold(&[]);
    for one in slow {
        assert_eq!(one.await.expect("no panic"), Ok(()));
    }
}
