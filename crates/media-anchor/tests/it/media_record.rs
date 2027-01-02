//! The media record of an anchored call: each release the B2BUA's command
//! queue settles leaves one record in the sink the host gives with its
//! relay, named by the call's incarnation as its CDR carries it. A release
//! the relay answers with its report records what each side carried; one it
//! answers not held, the session let go, says so; one no send reaches is
//! recorded at its give-up. A sink that never writes costs records, counted,
//! and never a call's end nor a command's send. A session never opened
//! still leaves the record of the release its call owed, not held, and a
//! late grant a second one: openings and releases are not equal. Each
//! scenario ends on the invariant: the releases counted equal the records
//! counted, written or dropped by every reason.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, MediaProfile, MediaRecord,
    MediaRecordSink, Open, Probe, RecordRefused, SessionEnd, SideMedia, SideRecord, SideReport,
    Tally, Unreachable, DEFAULT_RECORD_BOUND,
};
use b2bua::drain::DrainBounds;
use b2bua_harness::{settle_until, B2buaSut};
use media_anchor::RelayAnchor;
use media_harness::{reference_clip, ClipName};

use crate::scene::{Anchored, ALICE_MEDIA, BOB_MEDIA, HOP, OFFER, PAIR, SIDE_A, SIDE_B};
use crate::session_gone::established;

/// The records a sink wrote, in order.
#[derive(Default)]
pub struct Kept(Mutex<Vec<MediaRecord>>);

impl Kept {
    pub fn records(&self) -> Vec<MediaRecord> {
        self.0.lock().unwrap().clone()
    }
}

#[async_trait]
impl MediaRecordSink for Kept {
    async fn write(&self, record: &MediaRecord) -> Result<(), RecordRefused> {
        self.0.lock().unwrap().push(record.clone());
        Ok(())
    }
}

/// A sink whose every write waits for ever.
struct Stuck;

#[async_trait]
impl MediaRecordSink for Stuck {
    async fn write(&self, _record: &MediaRecord) -> Result<(), RecordRefused> {
        std::future::pending().await
    }
}

/// The scene of the test `name`, its B2BUA writing its records to `sink`
/// through a buffer of `bound`.
async fn recorded(name: &str, sink: Arc<dyn MediaRecordSink>, bound: NonZeroUsize) -> Anchored {
    let route =
        move |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port).relay_records(sink, bound);
    Anchored::with(name, 8, route).await
}

/// The one record `sink` holds.
fn the_record(sink: &Kept) -> MediaRecord {
    let records = sink.records();
    let [record] = records.as_slice() else { panic!("one record: {records:#?}") };
    record.clone()
}

/// The datagrams `side`, whose media was in the clear, carried.
fn in_the_clear(side: Option<SideRecord>) -> Option<SideReport> {
    side.map(|side| {
        assert_eq!((side.media.security, side.media.suite), (Some(MediaProfile::Rtp), None));
        SideReport { statistics: None, ..side.report }
    })
}

/// The incarnation the one CDR of `anchored` carries.
fn cdr_incarnation(anchored: &Anchored) -> String {
    let records = anchored.scene.b2bua.cdr_records();
    let [record] = records.as_slice() else { panic!("one CDR: {records:#?}") };
    record.incarnation.clone()
}

/// Every release the B2BUA of `anchored` counted handed one record,
/// counted written or dropped by its reason.
fn every_release_recorded(anchored: &Anchored) {
    let counts = anchored.scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!(counts.records(), counts.releases(), "one record a release: {counts:#?}");
}

/// Both parties talk through the relay, alice longer than bob, then alice
/// hangs up: the record of the release, the relay's report, holds on each
/// side what its party sent and what the other party sent it, as the
/// parties counted them.
#[tokio::test(start_paused = true)]
async fn a_call_released_with_a_report_leaves_one_record_of_what_each_party_sent() {
    let sink = Arc::new(Kept::default());
    let anchored = recorded("media-record-released", sink.clone(), DEFAULT_RECORD_BOUND).await;
    let scene = &anchored.scene;
    let mut dialog = established(&anchored).await;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let mut bob_clip = reference_clip(ClipName::Bob);
    bob_clip.truncate(bob_clip.len() / 2);
    let alice_plays = alice.say(reference_clip(ClipName::Alice), anchored.at(SIDE_A));
    let bob_plays = bob.say(bob_clip, anchored.at(SIDE_B));
    scene.h.advance(Duration::from_secs(2)).await;
    let alice_sent = alice_plays.await.unwrap();
    let bob_sent = bob_plays.await.unwrap();
    scene.h.advance(HOP * 2).await;
    alice.stop().await;
    bob.stop().await;
    assert!(bob_sent.packets > 0, "both parties talked");
    assert!(alice_sent.packets > bob_sent.packets, "alice talked longer: {alice_sent:?}");

    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    settle_until(|| !sink.records().is_empty()).await;

    let from_alice = Tally { packets: alice_sent.packets, bytes: alice_sent.bytes };
    let from_bob = Tally { packets: bob_sent.packets, bytes: bob_sent.bytes };
    let record = the_record(&sink);
    assert_eq!(record.incarnation, anchored.session_name(), "the session's name");
    assert_eq!(record.incarnation, cdr_incarnation(&anchored), "the CDR's incarnation");
    assert_eq!(record.pair, PAIR);
    assert_eq!(record.end, SessionEnd::Released);
    assert_eq!(
        in_the_clear(record.caller),
        Some(SideReport { received: from_alice, sent: from_bob, statistics: None })
    );
    assert_eq!(
        in_the_clear(record.callee),
        Some(SideReport { received: from_bob, sent: from_alice, statistics: None })
    );
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!((counts.sessions_opened, counts.releases_reported), (1, 1));
    assert_eq!(counts.records_written, 1);
    every_release_recorded(&anchored);
    anchored.finish().await;
}

/// The relay lets the answered call's session go: the call ends, and its
/// release, answered not held, leaves a record that says so, with no side.
#[tokio::test(start_paused = true)]
async fn a_session_the_relay_let_go_leaves_a_record_that_says_it_was_not_held() {
    let sink = Arc::new(Kept::default());
    let anchored = recorded("media-record-not-held", sink.clone(), DEFAULT_RECORD_BOUND).await;
    let scene = &anchored.scene;
    let _dialog = established(&anchored).await;
    scene.h.advance(HOP).await;
    assert!(anchored.relay.expire(anchored.session()).await.unwrap());
    scene.bob.receive("BYE").await.respond(200, "OK").await;
    scene.alice.receive("BYE").await.respond(200, "OK").await;
    scene.h.advance(HOP).await;
    settle_until(|| !sink.records().is_empty()).await;

    let record = the_record(&sink);
    assert_eq!(record.incarnation, cdr_incarnation(&anchored));
    assert_eq!((record.end, record.caller, record.callee), (SessionEnd::NotHeld, None, None));
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!((counts.releases_not_held, counts.releases_reported), (1, 0));
    every_release_recorded(&anchored);
    anchored.finish().await;
}

/// The anchor port over the relay, every release answered unreachable: the
/// relay not told.
struct ReleasesUnreachable(RelayAnchor);

#[async_trait]
impl AnchorPort for ReleasesUnreachable {
    fn pair(&self) -> &str {
        self.0.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.0.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        match command {
            AnchorCommand::Release(_) => Err(Unreachable("the test's relay is gone".into())),
            _ => self.0.send(command).await,
        }
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.0.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.0.probe().await
    }
}

/// The longest a release waits for its give-up from its hand-over: the
/// retry bound, a backoff and a send bound (`RelayBounds::give_up_horizon`).
const GIVE_UP: Duration = Duration::from_secs(37);

/// No send of the call's release reaches the relay: once its retry bound has
/// passed, the release is given up, and its record, written then, says so,
/// with no side. The call itself ended at its BYE.
#[tokio::test(start_paused = true)]
async fn a_release_given_up_leaves_a_record_at_the_give_up() {
    let sink = Arc::new(Kept::default());
    let kept = sink.clone();
    let route = move |bob_port| {
        let sink: Arc<dyn MediaRecordSink> = kept;
        B2buaSut::route_all_to("127.0.0.1", bob_port).relay_records(sink, DEFAULT_RECORD_BOUND)
    };
    let port = |anchor| Arc::new(ReleasesUnreachable(anchor)) as Arc<dyn AnchorPort>;
    let anchored = Anchored::through("media-record-given-up", 8, port, route).await;
    let scene = &anchored.scene;
    let mut dialog = established(&anchored).await;
    scene.hangup(&mut dialog).await;
    scene.h.advance(HOP).await;
    settle_until(|| scene.b2bua.is_reaped()).await;
    assert!(sink.records().is_empty(), "no record while the release is retried");

    for _ in 0..GIVE_UP.as_secs() {
        scene.h.advance(Duration::from_secs(1)).await;
    }
    settle_until(|| !sink.records().is_empty()).await;

    let record = the_record(&sink);
    let cdrs = scene.b2bua.cdr_records();
    let ended_at = cdrs.first().map(|cdr| cdr.terminated_at).expect("one CDR");
    assert_eq!(record.incarnation, cdr_incarnation(&anchored));
    assert_eq!((record.end, record.caller, record.callee), (SessionEnd::GivenUp, None, None));
    let waited = record.at - ended_at;
    assert!((30_000..=37_000).contains(&waited), "given up {waited} ms after the call ended");
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!(counts.releases_given_up, 1);
    every_release_recorded(&anchored);
    anchored.relay.release(anchored.session()).await.unwrap();
    anchored.finish().await;
}

/// The sink never writes, its buffer holding one record: three calls one
/// after the other each end at their BYE and release their session; the
/// first record is in the sink's hands, the second waits in the buffer, and
/// the third is dropped and counted. The worker's planned exit then counts
/// the two it never wrote dropped at its bound.
#[tokio::test(start_paused = true)]
async fn a_sink_that_never_writes_delays_no_call_end_and_its_records_past_the_bound_are_dropped() {
    let one = NonZeroUsize::MIN;
    let anchored = recorded("media-record-stuck-sink", Arc::new(Stuck), one).await;
    let scene = &anchored.scene;
    for _ in 0..3 {
        let mut dialog = established(&anchored).await;
        scene.hangup(&mut dialog).await;
        scene.h.advance(HOP).await;
        settle_until(|| scene.b2bua.is_reaped()).await;
        assert_eq!(anchored.sessions().await, 0, "its session released");
    }
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!(counts.releases_reported, 3);
    assert_eq!((counts.records_written, counts.records_dropped_full), (0, 1));
    scene.b2bua.drain(EXIT).await;
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!(counts.records_dropped_exit, 2, "in the sink's hands and in the buffer");
    every_release_recorded(&anchored);
    anchored.finish().await;
}

/// A planned exit with no call left: its release flush bounded at 1 s.
const EXIT: DrainBounds = DrainBounds {
    grace: Duration::from_secs(1),
    accept: Duration::ZERO,
    floor: Duration::ZERO,
    release_flush: Duration::from_secs(1),
    cdr_flush: Duration::ZERO,
    head_read: Duration::ZERO,
};

/// How long the relay takes to answer an opening of [`LateGrants`]: past
/// the opening's bound.
const LATE: Duration = Duration::from_secs(1);

/// The anchor port over the relay, every opening answered [`LATE`].
struct LateGrants(RelayAnchor);

#[async_trait]
impl AnchorPort for LateGrants {
    fn pair(&self) -> &str {
        self.0.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        tokio::time::sleep(LATE).await;
        self.0.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.0.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.0.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.0.probe().await
    }
}

/// The anchor port over the relay, every opening refused.
struct RefusesOpenings(RelayAnchor);

#[async_trait]
impl AnchorPort for RefusesOpenings {
    fn pair(&self) -> &str {
        self.0.pair()
    }

    async fn open(&self, _open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        Err(AnchorRefused("the test's relay has no ports".into()))
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.0.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.0.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.0.probe().await
    }
}

/// The scene of the test `name` on the relay port `port` builds, its B2BUA
/// writing its records to `sink`.
async fn recorded_through(
    name: &str,
    port: fn(RelayAnchor) -> Arc<dyn AnchorPort>,
    sink: Arc<dyn MediaRecordSink>,
) -> Anchored {
    let route = move |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).relay_records(sink, DEFAULT_RECORD_BOUND)
    };
    Anchored::through(name, 8, port, route).await
}

/// The relay refuses the call's opening: the call is answered 503, and the
/// release of the session it still owes, which the relay never held, leaves
/// one record, not held, with no side; no opening is counted, one release.
#[tokio::test(start_paused = true)]
async fn an_opening_the_relay_refuses_leaves_one_record_not_held() {
    let sink = Arc::new(Kept::default());
    let port = |anchor| Arc::new(RefusesOpenings(anchor)) as Arc<dyn AnchorPort>;
    let anchored = recorded_through("media-record-refused", port, sink.clone()).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    call.expect(503).await;
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    settle_until(|| !sink.records().is_empty()).await;

    let record = the_record(&sink);
    assert_eq!((record.end, record.caller, record.callee), (SessionEnd::NotHeld, None, None));
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    let opened = (counts.sessions_opened, counts.refused_by_relay, counts.releases_not_held);
    assert_eq!(opened, (0, 1, 1), "a release, no opening");
    every_release_recorded(&anchored);
    anchored.finish().await;
}

/// The relay grants the call's opening past its bound: the call is answered
/// 503 and its owed release, answered not held, leaves a first record; the
/// grant landing later is released, and leaves a second record of the same
/// incarnation, released with nothing carried; no opening is counted, two
/// releases.
#[tokio::test(start_paused = true)]
async fn a_late_grant_leaves_a_second_record_of_the_same_incarnation_released() {
    let sink = Arc::new(Kept::default());
    let port = |anchor| Arc::new(LateGrants(anchor)) as Arc<dyn AnchorPort>;
    let anchored = recorded_through("media-record-late-grant", port, sink.clone()).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    call.expect(503).await;
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    scene.h.advance(LATE).await;
    scene.h.advance(HOP).await;
    settle_until(|| sink.records().len() >= 2).await;

    let records = sink.records();
    let ends: Vec<SessionEnd> = records.iter().map(|record| record.end).collect();
    assert_eq!(ends, [SessionEnd::NotHeld, SessionEnd::Released], "{records:#?}");
    assert_eq!(records[0].incarnation, records[1].incarnation);
    let nothing = SideReport::default();
    for side in [&records[1].caller, &records[1].callee] {
        let side = side.as_ref().expect("the relay's report of it");
        assert_eq!(side.media, SideMedia::default(), "nothing said of a side not known");
        assert_eq!(SideReport { statistics: None, ..side.report.clone() }, nothing);
    }
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!((counts.sessions_opened, counts.releases()), (0, 2), "two releases, no opening");
    every_release_recorded(&anchored);
    assert_eq!(anchored.sessions().await, 0, "the late grant released");
    anchored.finish().await;
}
