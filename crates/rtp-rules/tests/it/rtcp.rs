//! Rule 7 (RFC 3550 §6.4.1, §11; RFC 3605 §2.1; RFC 5761 §5.1): an SR
//! names a source that sent RTP on the paired flow; an RR's source need not
//! send; RTCP goes to the port above an RTP address, to the RTP address
//! itself, or to the RTCP address a description stated.

use rtp_player_core::Script;
use rtp_rules::{Kind, Level};
use rtp_trace::Fate;
use rtp_wire::rtcp::{
    write_cname, write_receiver_report, write_sender_report, NtpTime, SenderInfo,
};
use rtp_wire::{Ssrc, Timestamp};

use crate::records::{
    addr, asserted, kinds, ms, only, reporting, talk, Sent, ALICE, ALICE_RTCP, BOB, BOB_RTCP,
};

/// A compound of `ssrc`: an SR when `sender`, else an RR, then its CNAME.
fn compound(ssrc: u32, sender: bool) -> Vec<u8> {
    let info = SenderInfo {
        ntp: NtpTime { seconds: 3_900_000_000, fraction: 0 },
        rtp_timestamp: Timestamp::new(8000),
        packet_count: 5,
        octet_count: 800,
    };
    let mut buf = [0u8; 256];
    let report = if sender {
        write_sender_report(Ssrc::new(ssrc), &info, &[], &mut buf).unwrap()
    } else {
        write_receiver_report(Ssrc::new(ssrc), &[], &mut buf).unwrap()
    };
    let sdes = write_cname(Ssrc::new(ssrc), "host@192.0.2.10", &mut buf[report..]).unwrap();
    buf[..report + sdes].to_vec()
}

fn rtcp(at_ms: u64, from: &str, to: &str, bytes: Vec<u8>) -> Sent {
    Sent { at_ms, from: addr(from), to: addr(to), bytes, fate: Fate::InFlight }
}

/// An RR and CNAME of `ssrc` sent at `at_ms` from `from` to `to`.
pub fn report_of(at_ms: u64, from: &str, to: &str, ssrc: u32) -> Sent {
    rtcp(at_ms, from, to, compound(ssrc, false))
}

#[test]
fn a_reporting_player_names_its_sending_source_on_the_port_above() {
    let sent =
        reporting(Script::say(vec![0; 24_000]), ms(3000), [ALICE, ALICE_RTCP], [BOB, BOB_RTCP]);
    let reports = sent.iter().filter(|s| s.to == addr(BOB_RTCP)).count();
    assert!(reports >= 2, "the player reported: {reports}");
    assert_eq!(kinds(&asserted(sent)), []);
}

/// Bob only listens: his RR names his own source, which sends nothing.
#[test]
fn a_receiver_report_of_a_source_that_sends_nothing_is_well_formed() {
    let mut sent = talk(0x7777, 5, 0);
    sent.push(rtcp(90, BOB_RTCP, ALICE_RTCP, compound(0x8888, false)));
    assert_eq!(kinds(&asserted(sent)), []);
}

#[test]
fn a_sender_report_of_a_source_that_sent_no_rtp_fails_a_test() {
    let mut sent = talk(0x7777, 5, 0);
    sent.push(rtcp(90, BOB_RTCP, ALICE_RTCP, compound(0x8888, true)));
    let report = asserted(sent);
    let silent = only(&report);
    assert_eq!((silent.kind, silent.level), (Kind::RtcpSenderSilent, Level::Gate));
    assert_eq!(silent.fact, "SR of SSRC 0x00008888, which sent no RTP on the paired flow");
    assert_eq!(silent.to, addr(ALICE_RTCP));
}

#[test]
fn rtcp_on_a_port_away_from_rtp_is_a_note() {
    let mut sent = talk(0x7777, 5, 0);
    sent.push(rtcp(90, ALICE_RTCP, "198.51.100.20:6000", compound(0x7777, true)));
    let report = asserted(sent);
    assert_eq!(kinds(&report), [(Kind::RtcpSenderSilent, 1), (Kind::RtcpPort, 1)]);
    let port = &report.findings()[1];
    assert_eq!(port.level, Level::Advisory);
    assert_eq!(port.fact, "RTCP to 198.51.100.20:6000, where no RTP is, nor on the port below");
}

/// RFC 5761: RTCP on the RTP port itself.
#[test]
fn rtcp_multiplexed_on_the_rtp_port_is_well_formed() {
    let mut sent = talk(0x7777, 5, 0);
    sent.push(rtcp(90, ALICE, BOB, compound(0x7777, true)));
    assert_eq!(kinds(&asserted(sent)), []);
}

/// Bob's answer states `a=rtcp:6000` (RFC 3605): alice's SR there is on
/// bob's RTCP port, of a source that sends him RTP.
#[test]
fn rtcp_to_a_stated_rtcp_port_is_well_formed() {
    use rtp_rules::{Description, Direction, Exchange, Options, Outcome, Session, Signalling};
    let described = |party: &str, rtp: &str, rtcp: &str, sent_ms| Description {
        party: party.to_string(),
        sent_ms,
        delivered_ms: Some(sent_ms + 1),
        rtp: Some(addr(rtp)),
        rtcp: Some(addr(rtcp)),
        direction: Direction::SendRecv,
        payload_types: Vec::new(),
    };
    let exchange = Exchange {
        offer: described("alice", ALICE, ALICE_RTCP, 0),
        outcome: Outcome::Answered(described("bob", BOB, "198.51.100.20:6000", 1)),
    };
    let signalling = Signalling {
        sessions: vec![Session { exchanges: vec![exchange], ended: None, opening_unseen: false }],
    };
    let mut sent = crate::records::talk(0x7777, 5, 10);
    sent.push(rtcp(200, ALICE_RTCP, "198.51.100.20:6000", compound(0x7777, true)));
    let options = Options {
        formats: crate::records::formats(),
        signalling: Some(signalling),
        ..Options::assert_exact()
    };
    let report =
        rtp_rules::check(&rtp_trace::MediaTrace::new(crate::records::records(sent)), options);
    assert_eq!(kinds(&report), []);
}
