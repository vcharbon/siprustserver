//! RTCP at its stated interval: an SR while the stream sends, an RR once it
//! sent nothing for two intervals, each with the CNAME, and a BYE at the end
//! (RFC 3550 §6.4, §6.5.1, §6.6).

use std::time::Duration;

use rtp_player_core::{
    ntp_at, ConfigError, ReportConfig, RtcpStep, RtpStep, Script, Stream, StreamConfig, Verb,
};
use rtp_wire::rtcp::{self, NtpTime, RtcpView, SenderInfo};
use rtp_wire::Ssrc;

use crate::wire::{ms, run, Rtp, SEED};

const CNAME: &str = "player@192.0.2.10";

fn reporting() -> Stream {
    let reports = Some(ReportConfig { interval: ms(5000), cname: CNAME.to_string(), limit: None });
    Stream::new(StreamConfig { reports, ..StreamConfig::default() }, SEED, Duration::ZERO).unwrap()
}

/// What one compound packet holds, in order.
#[derive(Debug, PartialEq, Eq)]
enum Part {
    Sender(Ssrc, SenderInfo),
    Receiver(Ssrc),
    Cname(Ssrc, String),
    Bye(Vec<Ssrc>),
}

fn parts(step: RtcpStep) -> Vec<Part> {
    let RtcpStep::Send(bytes) = step else { panic!("a report is due: {step:?}") };
    rtcp::packets(&bytes)
        .map(|packet| match packet.unwrap().view().unwrap() {
            RtcpView::SenderReport(sr) => {
                assert_eq!(sr.reports().len(), 0, "no source heard");
                Part::Sender(sr.ssrc(), sr.sender())
            }
            RtcpView::ReceiverReport(rr) => Part::Receiver(rr.ssrc()),
            RtcpView::SourceDescription(sdes) => {
                let chunk = sdes.chunks().next().unwrap();
                Part::Cname(
                    chunk.ssrc(),
                    String::from_utf8(chunk.cname().unwrap().to_vec()).unwrap(),
                )
            }
            RtcpView::Goodbye(bye) => Part::Bye(bye.sources().collect()),
            RtcpView::Opaque => panic!("only SR, RR, SDES and BYE are written"),
        })
        .collect()
}

#[test]
fn an_sr_and_the_cname_are_due_each_interval_while_the_stream_sends() {
    let mut s = reporting();
    let ssrc = s.ssrc();
    let play = s.play(Script::say(vec![0; 16_000]), Duration::ZERO);
    let sent: Vec<Rtp> = run(&mut s, play, Duration::ZERO).iter().map(Rtp::of).collect();
    assert_eq!(sent.len(), 100);
    assert_eq!(s.next_rtcp(Duration::ZERO, &[]), RtcpStep::Wait(ms(5000)));
    assert_eq!(s.next_rtcp(ms(4999), &[]), RtcpStep::Wait(ms(5000)));
    assert_eq!(s.report_due(), Some(ms(5000)));

    let report = parts(s.next_rtcp(ms(5000), &[]));
    let info = SenderInfo {
        ntp: NtpTime { seconds: 5, fraction: 0 },
        rtp_timestamp: rtp_wire::Timestamp::new(sent[0].timestamp.wrapping_add(40_000)),
        packet_count: 100,
        octet_count: 16_000,
    };
    assert_eq!(report, [Part::Sender(ssrc, info), Part::Cname(ssrc, CNAME.to_string())]);
    assert_eq!(s.next_rtcp(ms(5000), &[]), RtcpStep::Wait(ms(10_000)));
    assert!(
        matches!(parts(s.next_rtcp(ms(10_000), &[]))[0], Part::Sender(..)),
        "sent in the one before"
    );
    let quiet = parts(s.next_rtcp(ms(15_000), &[]));
    assert_eq!(quiet, [Part::Receiver(ssrc), Part::Cname(ssrc, CNAME.to_string())]);
}

#[test]
fn a_report_after_a_restart_counts_the_new_numbering_alone() {
    let mut s = reporting();
    let script = Script::say(vec![0; 320]).then(Verb::Restart).then(Verb::Say(vec![0; 160]));
    let play = s.play(script, Duration::ZERO);
    let sent: Vec<Rtp> = run(&mut s, play, Duration::ZERO).iter().map(Rtp::of).collect();
    assert_eq!(s.ssrc().get(), sent[2].ssrc);
    let [Part::Sender(ssrc, info), _] = &parts(s.next_rtcp(ms(5000), &[]))[..] else { panic!() };
    assert_eq!(ssrc.get(), sent[2].ssrc);
    assert_eq!((info.packet_count, info.octet_count), (1, 160));
}

#[test]
fn a_report_of_a_new_numbering_that_sent_nothing_is_an_rr() {
    let mut s = reporting();
    let script = Script::say(vec![0; 320]).then(Verb::Restart).then(Verb::Hold);
    let play = s.play(script, Duration::ZERO);
    assert_eq!(run(&mut s, play, Duration::ZERO).len(), 2);
    let report = parts(s.next_rtcp(ms(5000), &[]));
    let ssrc = s.ssrc();
    assert_eq!(report, [Part::Receiver(ssrc), Part::Cname(ssrc, CNAME.to_string())]);
}

#[test]
fn a_goodbye_ends_the_stream_with_a_bye_of_its_ssrc() {
    let mut s = reporting();
    let ssrc = s.ssrc();
    let play = s.play(Script::say(vec![0; 16_000]), Duration::ZERO);
    assert!(matches!(s.next_rtp(Duration::ZERO, play), RtpStep::Send(_)));
    let last = parts(s.goodbye(ms(1000), &[]));
    assert!(matches!(last[0], Part::Sender(s, info) if s == ssrc && info.packet_count == 1));
    assert_eq!(last[1..], [Part::Cname(ssrc, CNAME.to_string()), Part::Bye(vec![ssrc])]);
    assert_eq!(s.next_rtp(ms(1020), play), RtpStep::Done);
    assert_eq!(s.next_rtcp(ms(5000), &[]), RtcpStep::Off);
    assert_eq!(s.report_due(), None);
    assert_eq!(s.goodbye(ms(5000), &[]), RtcpStep::Off, "one goodbye");
}

#[test]
fn a_stream_without_reports_sends_no_rtcp() {
    let mut s = crate::wire::stream();
    assert_eq!(s.report_due(), None);
    assert_eq!(s.next_rtcp(ms(60_000), &[]), RtcpStep::Off);
    assert_eq!(s.goodbye(ms(60_000), &[]), RtcpStep::Off);
}

#[test]
fn a_report_configuration_is_refused_without_an_interval_or_with_a_long_cname() {
    let refused = |reports| {
        Stream::new(
            StreamConfig { reports: Some(reports), ..StreamConfig::default() },
            1,
            Duration::ZERO,
        )
        .err()
    };
    let zero = ReportConfig { interval: Duration::ZERO, cname: CNAME.to_string(), limit: None };
    assert_eq!(refused(zero), Some(ConfigError::Interval));
    let long = ReportConfig { interval: ms(5000), cname: "x".repeat(256), limit: None };
    assert_eq!(refused(long), Some(ConfigError::Cname(256)));
    let shared = StreamConfig { event_payload_number: 0, ..StreamConfig::default() };
    assert_eq!(
        Stream::new(shared, 1, Duration::ZERO).err(),
        Some(ConfigError::SharedPayloadType(0))
    );
    let ptime = StreamConfig { ptime_ms: 0, ..StreamConfig::default() };
    assert_eq!(Stream::new(ptime, 1, Duration::ZERO).err(), Some(ConfigError::Ptime(0)));
}

#[test]
fn an_ntp_timestamp_is_its_base_plus_the_elapsed_time_carried_into_the_seconds() {
    let base = NtpTime { seconds: 10, fraction: 0xf000_0000 };
    assert_eq!(ntp_at(base, ms(1500)), NtpTime { seconds: 12, fraction: 0x7000_0000 });
    let zero = NtpTime { seconds: 0, fraction: 0 };
    assert_eq!(ntp_at(zero, ms(250)), NtpTime { seconds: 0, fraction: 0x4000_0000 });
}

#[test]
fn a_stream_with_a_report_limit_sends_that_many_sent_at_their_interval_and_still_says_goodbye() {
    let reports =
        Some(ReportConfig { interval: ms(5000), cname: CNAME.to_string(), limit: Some(2) });
    let config = StreamConfig { reports, ..StreamConfig::default() };
    let mut s = Stream::new(config, SEED, Duration::ZERO).unwrap();
    assert!(matches!(s.next_rtcp(ms(5000), &[]), RtcpStep::Send(_)));
    assert_eq!(s.report_due(), Some(ms(10_000)), "a report its owner did not send counts for none");
    assert!(matches!(s.next_rtcp(ms(10_000), &[]), RtcpStep::Send(_)));
    s.report_sent();
    assert!(matches!(s.next_rtcp(ms(15_000), &[]), RtcpStep::Send(_)));
    s.report_sent();
    assert_eq!(s.report_due(), None, "the limit reached");
    assert_eq!(s.next_rtcp(ms(20_000), &[]), RtcpStep::Off);
    let goodbye = parts(s.goodbye(ms(21_000), &[]));
    assert!(matches!(goodbye.last(), Some(Part::Bye(_))), "{goodbye:?}");
}
