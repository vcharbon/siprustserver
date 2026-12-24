//! Lists take a while to read: who reads long ones keeps nobody else waiting.

use std::collections::HashSet;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use rustls::pki_types::UnixTime;
use sip_net::stream::Unfit;
use sip_tls::{Revocation, RevocationCheck, Tls, TlsSettings, VerifiedPath};
use sip_tls_testkit::{Holder, TestAuthority};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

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
        let _held = self.freed.wait_timeout_while(held, LONG, is_held);
        Revocation::Clear
    }

    fn changes(&self) -> watch::Receiver<u64> {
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
    fn comes(&self, label: &str) -> JoinHandle<bool> {
        let (tls, shows) = (self.tls.clone(), self.holder(label));
        tokio::spawn(async move { verdict(&tls, &shows).await.is_ok() })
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

/// Settings set right again cut nobody who waited meanwhile.
#[tokio::test]
async fn a_connection_that_waits_its_turn_is_judged_by_the_settings_of_then() {
    let mut three = Three::new();
    let mut open = Vec::new();
    for _ in 0..2 {
        open.push(tokio::spawn(three.open("customers").await));
    }
    three.check.hold(&["customers"]);
    three.change();
    three.asked(1).await;
    let wrong = peers(&[("*.elsewhere.example", "customers")]);
    three.tls.replace(&TlsSettings { policy: wrong, ..three.settings.clone() }).expect("serves");
    sleep(QUIET).await;
    three.tls.replace(&three.settings).expect("serves");
    three.check.hold(&[]);
    three.asked(2).await;
    assert!(open.iter().all(|unfit| !unfit.is_finished()), "none is cut");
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
    assert!(three.comes("second").await.expect("no panic"));
    assert!(slow.iter().all(|one| !one.is_finished()));
    three.check.hold(&[]);
    for one in slow {
        assert!(one.await.expect("no panic"));
    }
}
