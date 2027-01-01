//! The renewal of a side's keys on a worker's hold of a relay: what is asked,
//! what is refused, what the queue holds back meanwhile and what a late answer
//! leaves.

use std::collections::BTreeSet;
use std::sync::Mutex;

use async_trait::async_trait;
use b2bua_core::anchor::{
    grant_session, owe_session, AnchorCommand, AnchorSideId, CallAnchor, Release, RenewalCause,
    SideSecurity, SrtpSuite, Unaddressed,
};
use sip_clock::testkit::advance_settled;
use sip_clock::Clock;
use srtp::{MasterKey, Suite};

use super::*;
use crate::anchor::keys::Keys;
use crate::anchor::{
    AnchorGrant, Answer, MediaRelay, NoticeAddress, Open, Probe, RelayBounds, SessionReport,
    Unreachable,
};
use crate::router::test_support::answered;

/// What the relay answers a renewal.
#[derive(Clone, Copy)]
enum Says {
    /// The key drawn from this byte, after this long.
    Key(u8, Duration),
    /// Refused after this long.
    Refused(Duration),
}

/// A relay port that logs what reaches it, in order, answers a renewal as the
/// test says and a command after `delay`.
struct Renewing {
    says: Mutex<Says>,
    delay: Duration,
    log: Mutex<Vec<String>>,
}

fn key(byte: u8) -> RelayKey {
    let key = MasterKey::new(Suite::AesCm128HmacSha1_80, &[byte; 16], &[byte; 14]).unwrap();
    RelayKey { tag: 1, key: Arc::new(key) }
}

#[async_trait]
impl AnchorPort for Renewing {
    fn pair(&self) -> &str {
        "pair-a"
    }

    async fn open(&self, _: &Open) -> Result<AnchorGrant, AnchorRefused> {
        Err(AnchorRefused("no opening in these tests".to_string()))
    }

    async fn renew(&self, renew: &Renew) -> Result<Vec<RelayKey>, AnchorRefused> {
        self.log.lock().unwrap().push(format!("renew {:?}", renew.side));
        let says = *self.says.lock().unwrap();
        match says {
            Says::Key(byte, after) => {
                tokio::time::sleep(after).await;
                Ok(vec![key(byte)])
            }
            Says::Refused(after) => {
                tokio::time::sleep(after).await;
                Err(AnchorRefused("no key".to_string()))
            }
        }
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        let what = match command {
            AnchorCommand::Release(_) => "release".to_string(),
            AnchorCommand::Unaddressed(unaddressed) => format!("nowhere {:?}", unaddressed.side),
            AnchorCommand::Far(far) => format!("far {:?}", far.side),
        };
        self.log.lock().unwrap().push(what);
        tokio::time::sleep(self.delay).await;
        Ok(Answer::Released(SessionReport::default()))
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(BTreeSet::new())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        Ok(Probe::default())
    }

    fn secures_media(&self) -> bool {
        true
    }
}

/// A worker's hold on a relay that says `says`, and a call whose callee side
/// is secured under the key of byte 1.
struct Bench {
    port: Arc<Renewing>,
    worker: WorkerRelay,
    keys: Arc<Keys>,
    call: Call,
    owed: Renewal,
}

impl Bench {
    fn new(says: Says, delay: Duration) -> Self {
        let port = Arc::new(Renewing { says: Mutex::new(says), delay, log: Mutex::default() });
        let relay = MediaRelay::new(port.clone(), NoticeAddress::new("w0"));
        let (reentry, _) = tokio::sync::mpsc::unbounded_channel();
        let (worker, _task) = WorkerRelay::start(relay, reentry, Clock::test_at(0));
        let keys = Arc::new(Keys::at_random());
        let worker = worker.with_keys(Some(keys.clone()));
        let mut call = answered("w0", "w1", "keys");
        owe_session(&mut call, "pair-a");
        let suites = [SrtpSuite::AesCm128HmacSha1_80];
        let session = session_name(&call).to_string();
        let ours = keys.grant_all(&session, AnchorSideId::Callee, &suites, &[key(1)]);
        let at = |port| std::net::SocketAddr::from(([203, 0, 113, 1], port));
        let granted = CallAnchor::granted(at(30000), at(30002));
        let granted = CallAnchor { keys_sealed: true, ..granted };
        grant_session(&mut call, "pair-a", &granted.with_keys(AnchorSideId::Callee, ours));
        let security = SideSecurity::Secured { suites: suites.to_vec() };
        let owed = Renewal { side: AnchorSideId::Callee, security, cause: RenewalCause::Dialled };
        Self { port, worker, keys, call, owed }
    }

    async fn renew(&mut self) -> Result<(), AnchorRefused> {
        self.worker.renew(&mut self.call, &self.owed).await
    }

    fn session(&self) -> String {
        session_name(&self.call).to_string()
    }

    fn log(&self) -> Vec<String> {
        self.port.log.lock().unwrap().clone()
    }

    fn names(&self, byte: u8) -> bool {
        let anchor = b2bua_core::anchor::anchor_of(&self.call).expect("an anchor");
        let ours = anchor.callee.secured.expect("a secured side").ours;
        ours.iter().map(|key| key.handle).eq([self.keys.handle(&key(byte).key)])
    }

    /// The counts of renewals, each owed for a leg dialled: granted, refused.
    fn renewals(&self) -> (u64, u64) {
        let counts = self.worker.counts();
        assert_eq!((counts.renewals_granted.moved, counts.renewals_refused.moved), (0, 0));
        (counts.renewals_granted.dialled, counts.renewals_refused.dialled)
    }
}

const SOON: Duration = Duration::from_millis(50);
const LATE: Duration = Duration::from_millis(700);

#[tokio::test(start_paused = true)]
async fn a_side_renewed_holds_the_key_granted_and_no_other() {
    let mut bench = Bench::new(Says::Key(2, SOON), Duration::ZERO);
    bench.renew().await.expect("renewed");
    assert!(bench.names(2) && !bench.names(1));
    assert_eq!(bench.renewals(), (1, 0));
    bench.worker.hand_over(AnchorCommand::Release(Release::new(bench.session())));
    assert_eq!(bench.keys.held(), 0, "the release forgets both keys");
}

#[tokio::test(start_paused = true)]
async fn a_renewal_refused_or_giving_a_key_held_leaves_the_call_as_it_was() {
    for says in [Says::Refused(Duration::ZERO), Says::Key(1, SOON)] {
        let mut bench = Bench::new(says, Duration::ZERO);
        assert!(bench.renew().await.is_err());
        assert!(bench.names(1));
        assert_eq!((bench.renewals(), bench.keys.held()), ((0, 1), 1));
    }
}

#[tokio::test(start_paused = true)]
async fn a_renewal_that_misses_its_bound_is_refused_and_its_late_grant_released() {
    let mut bench = Bench::new(Says::Key(2, LATE), Duration::ZERO);
    let asked = Instant::now();
    assert_eq!(bench.renew().await, Err(AnchorRefused(UNANSWERED.to_string())));
    assert_eq!(asked.elapsed(), RelayBounds::default().open);
    bench.worker.hand_over(AnchorCommand::Release(Release::new(bench.session())));
    advance_settled(Duration::from_millis(100)).await;
    assert_eq!(bench.log(), ["renew Callee", "release"], "the call's own");
    advance_settled(LATE).await;
    assert_eq!(bench.log(), ["renew Callee", "release", "release"], "the late grant's");
}

/// The session is left to a call that goes on; one its call released may have
/// been made again by the renewal, and is released once more.
#[tokio::test(start_paused = true)]
async fn a_renewal_refused_late_releases_the_session_only_if_its_call_did() {
    for is_released in [true, false] {
        let mut bench = Bench::new(Says::Refused(LATE), Duration::ZERO);
        assert_eq!(bench.renew().await, Err(AnchorRefused(UNANSWERED.to_string())));
        if is_released {
            bench.worker.hand_over(AnchorCommand::Release(Release::new(bench.session())));
        }
        advance_settled(LATE).await;
        let log: &[&str] = match is_released {
            true => &["renew Callee", "release", "release"],
            false => &["renew Callee"],
        };
        assert_eq!(bench.log(), log);
    }
}

#[tokio::test(start_paused = true)]
async fn renewals_missed_open_the_breaker_and_the_next_is_refused_unasked() {
    let mut bench = Bench::new(Says::Key(2, LATE), Duration::ZERO);
    for _ in 0..RelayBounds::default().breaker_misses {
        assert!(bench.renew().await.is_err());
    }
    let asked = bench.log().len();
    assert_eq!(bench.renew().await, Err(AnchorRefused(BREAKER_OPEN.to_string())));
    assert_eq!(bench.log().len(), asked);
}

/// A statement in flight is answered before the renewal is asked, one queued
/// behind it is dropped, and a release handed over meanwhile leaves after.
#[tokio::test(start_paused = true)]
async fn the_sessions_commands_wait_for_the_renewal() {
    let mut bench = Bench::new(Says::Key(2, SOON), SOON);
    let nowhere =
        |side| AnchorCommand::Unaddressed(Unaddressed::new(session_name(&bench.call), side));
    bench.worker.hand_over(nowhere(AnchorSideId::Caller));
    advance_settled(Duration::from_millis(10)).await;
    bench.worker.hand_over(nowhere(AnchorSideId::Callee));
    let session = bench.session();
    let renewal = bench.worker.renew(&mut bench.call, &bench.owed);
    let release = async {
        tokio::time::sleep(Duration::from_millis(60)).await;
        bench.worker.hand_over(AnchorCommand::Release(Release::new(session)));
    };
    let (renewed, ()) = tokio::join!(renewal, release);
    renewed.expect("renewed");
    advance_settled(SOON).await;
    assert_eq!(bench.log(), ["nowhere Caller", "renew Callee", "release"]);
}

/// A statement the relay leaves unanswered past the bound: the renewal is not
/// asked, since the statement might land after it.
#[tokio::test(start_paused = true)]
async fn a_renewal_behind_a_statement_unanswered_is_refused_unasked() {
    let mut bench = Bench::new(Says::Key(2, SOON), LATE);
    let caller = Unaddressed::new(session_name(&bench.call), AnchorSideId::Caller);
    bench.worker.hand_over(AnchorCommand::Unaddressed(caller));
    advance_settled(Duration::from_millis(10)).await;
    assert_eq!(bench.renew().await, Err(AnchorRefused(STILL_SENDING.to_string())));
    assert_eq!(bench.log(), ["nowhere Caller"]);
}
