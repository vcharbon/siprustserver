//! What a change of a call costs the party that hears it, by a stand-in relay
//! that takes it late: shown by its figure, and a failure of a run that states
//! how soon the audio is back.

use callfuzz::heard::SLOW_CHANGE;
use callfuzz::{Dim, FuzzConfig};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::system_tests::{Call, Misdeed};
use super::*;

/// The first seed's audio at `rates` alone, its changes `gap` apart, that reads
/// as `fits` says.
fn first(rates: &[(Dim, u64)], gap: &str, fits: impl Fn(&str) -> bool) -> Drawn {
    let none = callfuzz::dims::TABLE.iter().fold(FuzzConfig::default(), |c, r| c.with(r.dim, 0));
    let none = FuzzConfig { change_gap: gap.parse().unwrap(), ..none };
    let config = rates.iter().fold(none, |config, (dim, pct)| config.with(*dim, *pct));
    let of = |seed| Drawn::of(seed, &config, Admits { digits: true, acts: true });
    (1..).map(of).find(|drawn| fits(&drawn.to_string())).unwrap()
}

async fn called(drawn: Drawn) -> Call {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    Call::on(&fabric, 0, (drawn, 40_000, JudgedBy::Packets)).await
}

/// The caller moves its audio once it talked for a second and holds the call
/// `until_ms` later, the relay sending to its old port for `late_ms`.
async fn moved(late_ms: u64, until_ms: u64) -> Heard {
    let drawn =
        first(&[(Dim::Move, 100)], "1200-2000", |text| text == "audio alice:move(same source)");
    let mut call = called(drawn).await;
    let addresses = call.audio.addresses();
    let to = addresses.iter().find(|(role, _)| *role == MOVED_ROLES[0]).unwrap().1;
    call.is_answered();
    call.goes_on_for(1000).await;
    call.reoffers((0, 2), (to, "sendrecv", "sendrecv"));
    call.goes_on_for(late_ms).await;
    call.parties[0] = to;
    call.goes_on_for(until_ms - late_ms).await;
    call.reoffers((0, 3), (to, "inactive", "inactive"));
    call.goes_on_for(1000).await;
    call.hangs_up();
    call.heard().await
}

/// The caller changes its source every 400 ms, the relay dropping the first
/// `late` packets of each it did not know.
async fn new_source(gap: &str, late: usize) -> Heard {
    let new = |text: &str| text.contains("alice:source(new+0ms)") && !text.contains("bob");
    let mut call = called(first(&[(Dim::Source, 50)], gap, new)).await;
    (call.misdeed, call.left) = (Misdeed::TakesASourceLate, late);
    call.is_answered();
    call.goes_on_for(6000).await;
    call.hangs_up();
    call.heard().await
}

fn clauses(heard: &Heard) -> Vec<&str> {
    heard.findings.iter().map(|finding| finding.clause.as_str()).collect()
}

/// The changes of `kind` toward the party of `leg`.
fn toward<'h>(heard: &'h Heard, kind: &str, leg: &str) -> Vec<&'h Change> {
    heard.changes.iter().filter(|change| change.kind == kind && change.to == leg).collect()
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_takes_a_move_300_ms_late_fails_a_run_that_allows_200() {
    let heard = moved(300, 400).await;
    let [change] = toward(&heard, "move", CALLER)[..] else { panic!("{:?}", heard.changes) };
    assert!((280..=320).contains(&change.interrupted_ms), "{change}");
    assert!((380..=420).contains(&change.owed_ms) && !change.never_heard, "{change}");
    assert_eq!(clauses(&heard), [""; 0], "the listener's quality holds");
    assert_eq!(clauses(&heard.clone().held_within(Some(400))), [""; 0]);
    assert_eq!(clauses(&heard.held_within(Some(200))), [SLOW_CHANGE]);
}

/// The hold that follows comes before the relay takes the move.
#[tokio::test(start_paused = true)]
async fn a_change_never_heard_fails_a_run_that_allows_less_than_it_owed() {
    let heard = moved(250, 250).await;
    let [change] = toward(&heard, "move", CALLER)[..] else { panic!("{:?}", heard.changes) };
    assert!(change.never_heard && change.interrupted_ms == change.owed_ms, "{change}");
    assert_eq!(clauses(&heard.clone().held_within(Some(300))), [""; 0]);
    assert_eq!(clauses(&heard.held_within(Some(200))), [SLOW_CHANGE]);
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_takes_a_source_300_ms_late_fails_a_run_that_allows_200() {
    let heard = new_source("400", 15).await;
    let changes = toward(&heard, "source", CALLEE);
    let new = changes.iter().filter(|change| change.interrupted_ms == 300).count();
    assert!(new > 0 && changes.iter().all(|c| [0, 300].contains(&c.interrupted_ms)), "{changes:?}");
    assert!(!clauses(&heard).contains(&SLOW_CHANGE));
    assert!(clauses(&heard.held_within(Some(200))).contains(&SLOW_CHANGE));
}

/// A relay that takes each change at once misses no more than what crosses it.
#[tokio::test(start_paused = true)]
async fn a_relay_that_takes_every_change_at_once_holds_within_two_packets() {
    let (one, other) = (moved(0, 400).await, new_source("400", 0).await);
    assert!(!toward(&one, "move", CALLER).is_empty() && !toward(&one, "move", CALLEE).is_empty());
    assert!(!toward(&other, "source", CALLEE).is_empty());
    for heard in [one, other] {
        assert!(heard.changes.iter().all(|c| c.interrupted_ms <= 40), "{:?}", heard.changes);
        assert_eq!(clauses(&heard.held_within(Some(40))), [""; 0]);
    }
}

/// The voice that follows a digit is dropped for as long as the relay goes on
/// taking the event.
#[tokio::test(start_paused = true)]
async fn a_relay_that_takes_the_voice_after_a_digit_300_ms_late_fails_a_run_that_allows_200() {
    let dials = |text: &str| text.contains("alice:digits(") && !text.contains("bob");
    let mut heard = Vec::new();
    for late in [0, 15] {
        let mut call = called(first(&[(Dim::Digits, 50)], "400", dials)).await;
        (call.misdeed, call.left) = (Misdeed::TakesTheVoiceLate, late);
        call.is_answered();
        call.goes_on_for(6000).await;
        call.hangs_up();
        heard.push(call.heard().await);
    }
    for (heard, late_ms) in heard.iter().zip([0, 300]) {
        let changes = toward(heard, "digits", CALLEE);
        assert!(changes.iter().any(|c| c.owed_ms > 300), "{changes:?}");
        assert!(changes.iter().all(|c| c.interrupted_ms == late_ms.min(c.owed_ms)), "{changes:?}");
        assert!(toward(heard, "digits", CALLER).is_empty());
    }
    let [sound, late] = [0, 1].map(|nth| heard[nth].clone().held_within(Some(200)));
    assert!(!clauses(&sound).contains(&SLOW_CHANGE) && clauses(&late).contains(&SLOW_CHANGE));
}
