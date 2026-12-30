//! What a change of a call costs the party that hears it, by a stand-in relay
//! that takes it late: shown by its figure, and a failure of a run that states
//! how soon the audio is back.

use callfuzz::heard::{Outcome, CLOSING, SLOW_CHANGE};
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

/// A call whose caller moves alone, answered, its first second said; and where
/// the caller moves to.
async fn about_to_move() -> (Call, SocketAddr) {
    let moves = |text: &str| text == "audio alice:move(same source)";
    let mut call = called(first(&[(Dim::Move, 100)], "1200-2000", moves)).await;
    let addresses = call.audio.addresses();
    let to = addresses.iter().find(|(role, _)| *role == MOVED_ROLES[0]).unwrap().1;
    call.is_answered();
    call.goes_on_for(1000).await;
    (call, to)
}

/// The caller moves its audio once it talked for a second and holds the call
/// `until_ms` later, the relay sending to its old port for `late_ms`.
async fn moved(late_ms: u64, until_ms: u64) -> Heard {
    let (mut call, to) = about_to_move().await;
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
    assert!((280..=320).contains(&change.wait_ms) && change.outcome == Outcome::Heard, "{change}");
    assert!((280..=320).contains(&change.missed_ms), "{change}");
    assert!((380..=420).contains(&change.owed_ms), "{change}");
    assert_eq!(clauses(&heard), [""; 0], "the listener's quality holds");
    assert_eq!(clauses(&heard.clone().held_within(Some(400))), [""; 0]);
    assert_eq!(clauses(&heard.held_within(Some(200))), [SLOW_CHANGE]);
}

/// The hold that follows comes before the relay takes the move: the wait lasts
/// until the way closes.
#[tokio::test(start_paused = true)]
async fn a_change_never_heard_fails_a_run_that_allows_less_than_it_owed() {
    let heard = moved(250, 250).await;
    let [change] = toward(&heard, "move", CALLER)[..] else { panic!("{:?}", heard.changes) };
    assert!((230..=250).contains(&change.wait_ms), "{change}");
    assert_eq!(change.outcome, Outcome::NeverHeard, "{change}");
    assert_eq!(clauses(&heard.clone().held_within(Some(300))), [""; 0]);
    assert_eq!(clauses(&heard.held_within(Some(200))), [SLOW_CHANGE]);
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_takes_a_source_300_ms_late_fails_a_run_that_allows_200() {
    let heard = new_source("400", 15).await;
    let changes = toward(&heard, "source", CALLEE);
    let new = changes.iter().filter(|change| change.wait_ms >= 300).count();
    let late = |c: &&&Change| c.wait_ms <= 20 || (300..=320).contains(&c.wait_ms);
    assert!(new > 0 && changes.iter().filter(late).count() == changes.len(), "{changes:?}");
    assert!(!clauses(&heard).contains(&SLOW_CHANGE));
    assert!(clauses(&heard.held_within(Some(200))).contains(&SLOW_CHANGE));
}

/// A relay that takes each change at once keeps no packet longer than its own
/// turn.
#[tokio::test(start_paused = true)]
async fn a_relay_that_takes_every_change_at_once_holds_within_a_packet() {
    let (one, other) = (moved(0, 400).await, new_source("400", 0).await);
    assert!(!toward(&one, "move", CALLER).is_empty() && !toward(&one, "move", CALLEE).is_empty());
    assert!(!toward(&one, CLOSING, CALLER).is_empty() && !toward(&one, CLOSING, CALLEE).is_empty());
    assert!(!toward(&other, "source", CALLEE).is_empty());
    for heard in [one, other] {
        let sound = |c: &Change| c.wait_ms <= 20 && c.outcome != Outcome::NeverHeard;
        assert!(heard.changes.iter().all(sound), "{:?}", heard.changes);
        assert_eq!(clauses(&heard.held_within(Some(20))), [""; 0]);
    }
}

/// The voice that follows a digit is dropped for 300 ms, or until the next one.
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
    for (heard, waits) in heard.iter().zip([0..=20, 201..=320]) {
        let changes = toward(heard, "digits", CALLEE);
        let long: Vec<_> = changes.iter().filter(|change| change.owed_ms > 300).collect();
        assert!(!long.is_empty(), "{changes:?}");
        assert!(long.iter().all(|change| waits.contains(&change.wait_ms)), "{changes:?}");
        assert!(toward(heard, "digits", CALLER).is_empty());
    }
    let [sound, late] = [0, 1].map(|nth| heard[nth].clone().held_within(Some(200)));
    assert!(!clauses(&sound).contains(&SLOW_CHANGE) && clauses(&late).contains(&SLOW_CHANGE));
}

/// Four re-offers 100 ms apart, the relay deaf from the first to the last: the
/// wait is the first one's, and the others are in it.
#[tokio::test(start_paused = true)]
async fn a_wait_is_the_changes_it_began_in() {
    let mut call = called(tests::drawn(1, &[])).await;
    call.is_answered();
    call.goes_on_for(1000).await;
    for nth in 2..6 {
        call.reoffers((0, nth), (call.parties[0], "sendrecv", "sendrecv"));
        call.does_for(Misdeed::Deaf, 100).await;
    }
    call.goes_on_for(1000).await;
    call.hangs_up();
    let heard = call.heard().await;
    let changes = toward(&heard, "reoffer", CALLEE);
    let waits: Vec<_> = changes.iter().map(|change| change.wait_ms >= 380).collect();
    assert_eq!(waits, [true, false, false, false], "{changes:?}");
    let outcomes = changes[1..3].iter().map(|change| change.outcome).collect::<Vec<_>>();
    assert_eq!(outcomes, [Outcome::InAnEarlierWait; 2]);
}

/// The generator does not run for the 400 ms the relay's packets come in: its
/// listener may have waited as long, and no one can tell.
#[tokio::test(start_paused = true)]
async fn what_a_generator_reads_late_is_neither_a_wait_nor_held_within_a_bound() {
    for (stalled, slow) in [(false, vec![SLOW_CHANGE]), (true, vec![])] {
        let mut call = called(tests::drawn(1, &[])).await;
        call.is_answered();
        call.goes_on_for(1000).await;
        call.reoffers((0, 2), (call.parties[0], "sendrecv", "sendrecv"));
        call.does_for(Misdeed::Queues, 400).await;
        call.goes_on_for(1000).await;
        call.hangs_up();
        let stalls = if stalled { Stalls::from((1000, 1400)) } else { Stalls::default() };
        let heard = call.recorded_with(stalls).await;
        let unmeasured = |within_ms| heard.changes.iter().any(|c| c.is_unmeasured(within_ms));
        assert_eq!((unmeasured(200), unmeasured(500)), (stalled, false), "{:?}", heard.changes);
        assert_eq!(clauses(&heard.held_within(Some(200))), slow);
    }
}

/// The relay sends on what it kept for 400 ms while the generator runs, as what
/// it reads then shows, though it is late a while more.
#[tokio::test(start_paused = true)]
async fn what_a_generator_reads_before_it_is_late_no_more_is_a_wait() {
    let mut call = called(tests::drawn(1, &[])).await;
    call.is_answered();
    call.goes_on_for(1000).await;
    call.reoffers((0, 2), (call.parties[0], "sendrecv", "sendrecv"));
    call.does_for(Misdeed::Queues, 400).await;
    call.goes_on_for(1000).await;
    call.hangs_up();
    let heard = call.recorded_with(Stalls::from((1000, 1440))).await;
    assert_eq!(clauses(&heard.held_within(Some(200))), [SLOW_CHANGE]);
}

/// 100 ms the relay kept of the callee's audio, sent as the caller's move is
/// accepted to the port it leaves, or to its new one.
#[tokio::test(start_paused = true)]
async fn audio_that_crosses_a_move_is_heard_on_either_port() {
    for new in [false, true] {
        let (mut call, to) = about_to_move().await;
        let old = call.parties[0];
        call.misdeed = Misdeed::Queues;
        call.goes_on_for(100).await;
        call.reoffers((0, 2), (to, "sendrecv", "sendrecv"));
        call.parties[0] = if new { to } else { old };
        call.does_for(Misdeed::Queues, 0).await;
        call.parties[0] = to;
        call.goes_on_for(1000).await;
        call.hangs_up();
        let heard = call.heard().await;
        let [answer] = toward(&heard, "answer", CALLER)[..] else { panic!("{:?}", heard.changes) };
        assert!((80..=110).contains(&answer.wait_ms) && answer.missed_ms == 0, "{new}: {answer}");
    }
}

/// The caller hears on the port it offers before its offer is accepted.
#[tokio::test(start_paused = true)]
async fn audio_at_the_port_a_party_offers_ends_a_wait() {
    let (mut call, to) = about_to_move().await;
    call.does_for(Misdeed::Deaf, 100).await;
    call.asks((0, 2), (to, "sendrecv", "sendrecv"));
    call.parties[0] = to;
    call.goes_on_for(300).await;
    call.accepts((0, 2), "sendrecv");
    call.goes_on_for(1000).await;
    call.hangs_up();
    let heard = call.heard().await;
    let [answer] = toward(&heard, "answer", CALLER)[..] else { panic!("{:?}", heard.changes) };
    assert!((80..=120).contains(&answer.wait_ms), "{answer}");
}

/// The caller re-offers its session, its peer goes on with it, and the system
/// tells the caller to say nothing for the 300 ms left.
#[tokio::test(start_paused = true)]
async fn what_a_party_is_wrongly_told_not_to_say_is_waited_for() {
    for (told, slow) in [("sendrecv", vec![]), ("sendonly", vec![SLOW_CHANGE])] {
        let mut call = called(tests::drawn(1, &[])).await;
        call.is_answered();
        call.goes_on_for(1000).await;
        call.asks((0, 2), (call.parties[0], "sendrecv", "sendrecv"));
        call.accepts_told((0, 2), ("sendrecv", told));
        call.goes_on_for(300).await;
        call.hangs_up();
        let heard = call.heard().await;
        let never = toward(&heard, "reoffer", CALLEE)[0].outcome == Outcome::NeverHeard;
        assert_eq!(never, told == "sendonly", "{:?}", heard.changes);
        assert_eq!(clauses(&heard.held_within(Some(200))), slow, "{told}");
    }
}

/// The generator did not run from the last of a hold of 500 ms to the resume's
/// first audio: that was not sent while the way was closed.
#[tokio::test(start_paused = true)]
async fn what_is_read_late_as_a_way_opens_again_is_not_heard_while_it_was_closed() {
    let mut call = called(tests::drawn(1, &[])).await;
    let own = call.parties[0];
    call.is_answered();
    call.goes_on_for(1000).await;
    call.reoffers((0, 2), (own, "inactive", "inactive"));
    call.goes_on_for(500).await;
    call.reoffers((0, 3), (own, "sendrecv", "sendrecv"));
    call.goes_on_for(500).await;
    call.hangs_up();
    let heard = call.recorded_with(Stalls::from((1490, 1530))).await;
    let [closing] = toward(&heard, CLOSING, CALLER)[..] else { panic!("{:?}", heard.changes) };
    assert!(closing.wait_ms <= 20, "{closing}");
}

/// The relay takes nothing while the caller's move waits for its answer: what it
/// says from the port it leaves is owed no one, what it is to hear on either is.
#[tokio::test(start_paused = true)]
async fn a_mover_is_owed_its_peers_audio_while_its_move_waits_for_its_answer() {
    let (mut call, to) = about_to_move().await;
    call.asks((0, 2), (to, "sendrecv", "sendrecv"));
    call.does_for(Misdeed::Deaf, 300).await;
    call.accepts((0, 2), "sendrecv");
    call.parties[0] = to;
    call.goes_on_for(1000).await;
    call.hangs_up();
    let heard = call.heard().await;
    let longest = |leg| {
        let toward = heard.changes.iter().filter(|change| change.to == leg);
        toward.map(|change| change.wait_ms).max().unwrap()
    };
    assert!((280..=320).contains(&longest(CALLER)), "{:?}", heard.changes);
    assert!(longest(CALLEE) <= 20, "{:?}", heard.changes);
    assert_eq!(heard.unmeasured_ms, [300]);
}

/// The relay takes nothing while the caller waits 300 ms to be told it may hold
/// its peer.
#[tokio::test(start_paused = true)]
async fn what_an_offer_may_close_is_owed_no_one_while_it_waits_for_its_answer() {
    let mut call = called(tests::drawn(1, &[])).await;
    call.is_answered();
    call.goes_on_for(1000).await;
    call.asks((0, 2), (call.parties[0], "sendonly", "sendonly"));
    call.does_for(Misdeed::Deaf, 300).await;
    call.accepts((0, 2), "recvonly");
    call.goes_on_for(1000).await;
    call.hangs_up();
    let heard = call.heard().await;
    let toward_the_holder = heard.changes.iter().filter(|change| change.to == CALLER);
    assert!(toward_the_holder.clone().count() > 0);
    assert!(toward_the_holder.clone().all(|c| c.wait_ms <= 20), "{:?}", heard.changes);
    assert_eq!(heard.unmeasured_ms, [300]);
}

/// The relay takes nothing between a re-offer and a hold of 300 ms: what its
/// listener waited for comes with the resume, the hold no part of the wait. One
/// no resume follows ends it unheard.
#[tokio::test(start_paused = true)]
async fn a_wait_goes_on_past_a_hold_which_is_no_part_of_it() {
    for resumed in [true, false] {
        let mut call = called(tests::drawn(1, &[])).await;
        let own = call.parties[0];
        call.is_answered();
        call.goes_on_for(1000).await;
        call.reoffers((0, 2), (own, "sendrecv", "sendrecv"));
        call.does_for(Misdeed::Deaf, 100).await;
        call.reoffers((0, 3), (own, "inactive", "inactive"));
        call.goes_on_for(300).await;
        if resumed {
            call.reoffers((0, 4), (own, "sendrecv", "sendrecv"));
        }
        call.goes_on_for(500).await;
        call.hangs_up();
        let heard = call.heard().await;
        for leg in [CALLER, CALLEE] {
            let reoffer = toward(&heard, "reoffer", leg)[0];
            let outcome = if resumed { Outcome::Heard } else { Outcome::NeverHeard };
            assert_eq!(reoffer.outcome, outcome, "{:?}", heard.changes);
            assert!((80..=140).contains(&reoffer.wait_ms), "{reoffer}");
            let resumes = toward(&heard, "resume", leg);
            assert!(resumes.iter().all(|resume| resume.outcome == Outcome::Heard));
            assert_eq!(resumes.len(), usize::from(resumed));
        }
    }
}

/// A system that writes its own audio hands on no packet its listener is owed.
#[tokio::test(start_paused = true)]
async fn a_call_judged_by_its_audio_has_no_figure_of_a_change() {
    for (by, measured) in [(JudgedBy::Packets, true), (JudgedBy::Audio, false)] {
        let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
        let mut call = Call::on(&fabric, 0, (tests::drawn(1, &[]), 40_000, by)).await;
        call.is_answered();
        call.goes_on_for(1000).await;
        call.hangs_up();
        assert_eq!(!call.heard().await.changes.is_empty(), measured, "{by:?}");
    }
}

/// Four digits of a talk another follows at once, on a sound relay.
#[tokio::test(start_paused = true)]
async fn every_digit_of_a_talk_is_sent_before_the_next_talk() {
    let none = callfuzz::dims::TABLE.iter().fold(FuzzConfig::default(), |c, r| c.with(r.dim, 0));
    let none = FuzzConfig { change_gap: "0".parse().unwrap(), ..none };
    let config = none.with(Dim::Digits, 100).with(Dim::Source, 100);
    let four = |drawn: &Drawn| {
        let mut talks = drawn.parties.iter().flat_map(|said| &said.talks);
        talks.any(|talk| talk.until_ms.is_some() && talk.digits.len() == 4)
    };
    let of = |seed| Drawn::of(seed, &config, Admits { digits: true, acts: true });
    for drawn in (1..).map(of).filter(four).take(5) {
        let (lasts_ms, text) = (drawn.lasts_ms(), drawn.to_string());
        let mut call = called(drawn).await;
        call.is_answered();
        call.goes_on_for(lasts_ms + 1000).await;
        call.hangs_up();
        assert_eq!(clauses(&call.heard().await), [""; 0], "{text}");
    }
}
