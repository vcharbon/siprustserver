use std::sync::Mutex as StdMutex;
use std::time::Duration;

use super::super::{
    Direction, Dropped, JitterMicros, MediaProfile, Numbers, Reported, RtpStatistics,
    SideStatistics, SourceStatistics, SrtpSuite, StreamStatistics,
};
use super::*;
use crate::anchor::port::Tally as Flow;

/// A sink that keeps what it writes, refuses the records `refuse` names,
/// panics on those `panic` names, and holds each write for `hold`.
#[derive(Default)]
struct Kept {
    written: StdMutex<Vec<MediaRecord>>,
    refuse: Vec<&'static str>,
    panic: Vec<&'static str>,
    hold: Option<Duration>,
}

#[async_trait]
impl MediaRecordSink for Kept {
    async fn write(&self, record: &MediaRecord) -> Result<(), RecordRefused> {
        if let Some(hold) = self.hold {
            tokio::time::sleep(hold).await;
        }
        let name = record.incarnation.as_str();
        assert!(!self.panic.contains(&name), "the sink panics on {name}");
        if self.refuse.contains(&name) {
            return Err(RecordRefused("refused by the test".into()));
        }
        self.written.lock().unwrap().push(record.clone());
        Ok(())
    }
}

/// Let the writer task go as far as it can on the paused current-thread
/// runtime.
async fn yields() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

fn report(packets: u64) -> SessionReport {
    let side = SideReport {
        received: Flow { packets, bytes: packets * 172 },
        sent: Flow { packets: packets + 1, bytes: (packets + 1) * 172 },
        ..SideReport::default()
    };
    SessionReport { caller: Some(side), callee: None }
}

fn started(sink: Arc<Kept>, bound: usize) -> Recorder {
    let bound = NonZeroUsize::new(bound).unwrap();
    let (recorder, writer) = Recorder::start(sink, bound, "pair-a", Clock::test_at(1_000));
    tokio::spawn(writer);
    recorder
}

const RTP: SideMedia =
    SideMedia { security: Some(MediaProfile::Rtp), suite: None, direction: None };

const SRTP: SideMedia = SideMedia {
    security: Some(MediaProfile::Srtp),
    suite: Some(SrtpSuite::AeadAes128Gcm),
    direction: None,
};

/// A record names the session, the pair and the instant on the worker's
/// clock, and holds each side as the report gives it and as the release says
/// it was secured.
#[tokio::test(start_paused = true)]
async fn a_record_holds_the_session_its_pair_its_instant_and_the_report() {
    let sink = Arc::new(Kept::default());
    let recorder = started(sink.clone(), 4);
    tokio::time::advance(Duration::from_millis(250)).await;
    let answered_at = Some(1_200);
    let release = Release { caller: SRTP, answered_at, ..Release::new("w0|c@h|t#k1") };
    recorder.record(&release, SessionEnd::Released, report(3));
    yields().await;
    let expected = MediaRecord {
        incarnation: "w0|c@h|t#k1".into(),
        pair: "pair-a".into(),
        at: 1_250,
        end: SessionEnd::Released,
        answered_at,
        caller: Some(SideRecord { report: report(3).caller.unwrap(), media: SRTP }),
        callee: None,
    };
    assert_eq!(*sink.written.lock().unwrap(), [expected]);
    assert_eq!(recorder.counts(), RecordCounts { written: 1, ..RecordCounts::default() });
}

/// A record handed while the buffer holds its bound is dropped and counted;
/// the buffered ones are written.
#[tokio::test(start_paused = true)]
async fn a_record_handed_to_a_full_buffer_is_dropped_and_counted() {
    let sink = Arc::new(Kept { hold: Some(Duration::from_secs(1)), ..Kept::default() });
    let recorder = started(sink.clone(), 1);
    recorder.record(&Release::new("w0|a@h|t#k1"), SessionEnd::Released, report(1));
    yields().await;
    recorder.record(&Release::new("w0|b@h|t#k2"), SessionEnd::Released, report(1));
    recorder.record(&Release::new("w0|c@h|t#k3"), SessionEnd::Released, report(1));
    assert_eq!(recorder.counts().dropped_full, 1, "the third, the buffer holding the second");
    for _ in 0..2 {
        tokio::time::advance(Duration::from_secs(1)).await;
        yields().await;
    }
    let names: Vec<String> =
        sink.written.lock().unwrap().iter().map(|r| r.incarnation.clone()).collect();
    assert_eq!(names, ["w0|a@h|t#k1", "w0|b@h|t#k2"]);
    let counts = RecordCounts { written: 2, dropped_full: 1, ..RecordCounts::default() };
    assert_eq!(recorder.counts(), counts);
}

/// A record the sink refuses is counted dropped as refused, and one whose
/// write panics too, the writer started again and counted: the next record
/// is written.
#[tokio::test(start_paused = true)]
async fn a_refused_or_panicked_write_is_counted_and_the_writer_goes_on() {
    let sink = Arc::new(Kept {
        refuse: vec!["w0|a@h|t#k1"],
        panic: vec!["w0|b@h|t#k2"],
        ..Kept::default()
    });
    let recorder = started(sink.clone(), 4);
    for name in ["w0|a@h|t#k1", "w0|b@h|t#k2", "w0|c@h|t#k3"] {
        recorder.record(&Release::new(name), SessionEnd::NotHeld, SessionReport::default());
    }
    yields().await;
    let names: Vec<String> =
        sink.written.lock().unwrap().iter().map(|r| r.incarnation.clone()).collect();
    assert_eq!(names, ["w0|c@h|t#k3"]);
    let counts =
        RecordCounts { written: 1, dropped_refused: 2, restarts: 1, ..RecordCounts::default() };
    assert_eq!(recorder.counts(), counts);
}

/// The settle returns once every record handed is written, and at its
/// deadline while the sink still holds one.
#[tokio::test(start_paused = true)]
async fn the_settle_waits_for_the_records_handed_within_its_deadline() {
    let sink = Arc::new(Kept { hold: Some(Duration::from_millis(300)), ..Kept::default() });
    let recorder = started(sink.clone(), 4);
    recorder.record(&Release::new("w0|a@h|t#k1"), SessionEnd::GivenUp, SessionReport::default());
    let start = Instant::now();
    recorder.settle(start + Duration::from_secs(5)).await;
    assert_eq!(start.elapsed(), Duration::from_millis(300), "once the record is written");
    assert_eq!(recorder.counts().written, 1);

    recorder.record(&Release::new("w0|b@h|t#k2"), SessionEnd::GivenUp, SessionReport::default());
    let start = Instant::now();
    recorder.settle(start + Duration::from_millis(100)).await;
    assert_eq!(start.elapsed(), Duration::from_millis(100), "at the deadline");
    assert_eq!(recorder.counts().written, 1, "the second still in the sink's hands");
}

/// A record reads as one JSON object, its end in snake case; a side
/// in the clear names no suite.
#[test]
fn a_record_serialises_its_end_and_each_side() {
    let record = MediaRecord {
        incarnation: "w0|c@h|t#k1".into(),
        pair: "pair-a".into(),
        at: 7,
        end: SessionEnd::NotHeld,
        answered_at: None,
        caller: Some(SideRecord { report: report(1).caller.unwrap(), media: RTP }),
        callee: Some(SideRecord { report: SideReport::default(), media: SRTP }),
    };
    let json = serde_json::to_value(&record).unwrap();
    let expected = serde_json::json!({
        "incarnation": "w0|c@h|t#k1",
        "pair": "pair-a",
        "at": 7,
        "end": "not_held",
        "caller": {
            "received": { "packets": 1, "bytes": 172 },
            "sent": { "packets": 2, "bytes": 344 },
            "security": "rtp",
        },
        "callee": {
            "received": { "packets": 0, "bytes": 0 },
            "sent": { "packets": 0, "bytes": 0 },
            "security": "srtp",
            "suite": "AEAD_AES_128_GCM",
        },
    });
    assert_eq!(json, expected);
}

/// A side's statistics stand beside what it carried, each under its own name;
/// what the relay does not know is left out.
#[test]
fn a_record_serialises_what_the_relay_knows_of_a_side_and_no_more() {
    let stream = StreamStatistics {
        packets: 5,
        numbers: Some(Numbers {
            expected: 7,
            lost: 3,
            duplicated: 1,
            out_of_order: 2,
            restarts: 4,
            gaps_forgiven: 6,
        }),
        first_at: Some(1_000),
        last_at: Some(2_000),
        jitter_us: Some(JitterMicros { mean: 140, highest: 900 }),
        payload_types: Some(vec![0, 101]),
    };
    let counted = SideStatistics {
        received_rtcp: Some(Flow { packets: 8, bytes: 416 }),
        sent_rtcp: Some(Flow { packets: 9, bytes: 468 }),
        rtp: Some(RtpStatistics {
            all: stream.clone(),
            unfollowed: Some(0),
            sources: Some(vec![SourceStatistics { ssrc: 77, stream }]),
        }),
        dropped: Some(Dropped { strict_source: 1, overflowed: Some(2), ..Dropped::default() }),
        unsealed: Some(3),
        reported: Some(Reported { round_trip_ms: Some(40), samples: 2, ..Reported::default() }),
    };
    let scarce = SideStatistics {
        rtp: Some(RtpStatistics {
            all: StreamStatistics { packets: 5, ..StreamStatistics::default() },
            unfollowed: None,
            sources: Some(vec![SourceStatistics {
                ssrc: 77,
                stream: StreamStatistics { packets: 5, ..StreamStatistics::default() },
            }]),
        }),
        reported: Some(Reported {
            loss_percent: 25,
            jitter_ms: Some(20),
            round_trip_ms: None,
            samples: 6,
        }),
        ..SideStatistics::default()
    };
    let side = |statistics, direction| SideRecord {
        report: SideReport { statistics: Some(Box::new(statistics)), ..SideReport::default() },
        media: SideMedia { direction: Some(direction), ..RTP },
    };
    let record = MediaRecord {
        incarnation: "w0|c@h|t#k1".into(),
        pair: "pair-a".into(),
        at: 2_500,
        end: SessionEnd::Released,
        answered_at: Some(900),
        caller: Some(side(counted, Direction::SendRecv)),
        callee: Some(side(scarce, Direction::Inactive)),
    };
    let of_stream = serde_json::json!({
        "packets": 5, "expected": 7, "lost": 3, "duplicated": 1, "out_of_order": 2,
        "restarts": 4, "gaps_forgiven": 6, "first_at": 1_000, "last_at": 2_000,
        "jitter_us": { "mean": 140, "highest": 900 }, "payload_types": [0, 101],
    });
    let (mut rtp, mut source) = (of_stream.clone(), of_stream);
    source["ssrc"] = 77.into();
    rtp["unfollowed"] = 0.into();
    rtp["sources"] = serde_json::json!([source]);
    let none = serde_json::json!({ "packets": 0, "bytes": 0 });
    let expected = serde_json::json!({
        "incarnation": "w0|c@h|t#k1", "pair": "pair-a", "at": 2_500, "end": "released",
        "answered_at": 900,
        "caller": {
            "received": none, "sent": none, "security": "rtp", "direction": "sendrecv",
            "received_rtcp": { "packets": 8, "bytes": 416 },
            "sent_rtcp": { "packets": 9, "bytes": 468 },
            "rtp": rtp,
            "dropped": {
                "strict_source": 1, "not_stated": 0, "no_destination": 0, "withheld": 0,
                "malformed": 0, "not_authentic": 0, "replayed": 0, "key_spent": 0,
                "overflowed": 2,
            },
            "unsealed": 3,
            "reported": { "loss_percent": 0, "round_trip_ms": 40, "samples": 2 },
        },
        "callee": {
            "received": none, "sent": none, "security": "rtp", "direction": "inactive",
            "rtp": { "packets": 5, "sources": [{ "ssrc": 77, "packets": 5 }] },
            "reported": { "loss_percent": 25, "jitter_ms": 20, "samples": 6 },
        },
    });
    assert_eq!(serde_json::to_value(&record).unwrap(), expected);
}
