use std::net::SocketAddr;

use rtp_trace::{Fate, Flow, Packet, StreamEventKind, DEFAULT_GAP_MS};
use rtp_wire::rtcp::write_receiver_report;
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use sip_message::ToolReading;

use super::{AnnouncedBy, Attachment, Author, Signalled, StreamScreening};
use crate::flow::{build_flows, FlowConfig, Flows};
use crate::Datagram;

mod chain;
mod exchanges;
mod unseen_start;

const ELEMENT_SIP: &str = "203.0.113.1:5060";
const ELEMENT_OUT: &str = "203.0.113.1:5070";
const SIDE_A: &str = "203.0.113.1:30000";
const SIDE_B: &str = "203.0.113.1:30002";
const ALICE_SIP: &str = "192.0.2.10:5060";
const BOB_SIP: &str = "198.51.100.20:5060";
const ALICE_RTP: &str = "192.0.2.10:49170";
const ALICE_RTCP: &str = "192.0.2.10:49171";
const BOB_RTP: &str = "198.51.100.20:5004";
const BOB_RTCP: &str = "198.51.100.20:5005";
const ALICE_SSRC: u32 = 0x0a11_ce00;
const BOB_SSRC: u32 = 0x0b0b_0000;
const EVENT_TYPE: u8 = 101;

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn dg(ts_us: u64, src: &str, dst: &str, payload: &[u8]) -> Datagram {
    Datagram { ts_us, src: at(src), dst: at(dst), payload: payload.to_vec(), probe: 0 }
}

/// A description received at `ip`:`port`, PCMA with telephone events on
/// [`EVENT_TYPE`].
fn sdp(user: &str, ip: &str, port: u16) -> String {
    format!(
        "v=0\r\no={user} 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 8 {EVENT_TYPE}\r\na=rtpmap:8 PCMA/8000\r\n\
         a=rtpmap:{EVENT_TYPE} telephone-event/8000\r\n"
    )
}

fn invite(call_id: &str, body: &str) -> Vec<u8> {
    format!(
        "INVITE sip:bob@198.51.100.20 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK{call_id}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@192.0.2.10>;tag=caller\r\n\
         To: <sip:bob@198.51.100.20>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@192.0.2.10>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn ok(call_id: &str, body: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 200 OK\r\n\
         Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK{call_id}\r\n\
         From: <sip:alice@192.0.2.10>;tag=caller\r\n\
         To: <sip:bob@198.51.100.20>;tag=callee\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:bob@198.51.100.20>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The INVITE and its 200 of call `call_id` at `t_us`, alice receiving at
/// [`ALICE_RTP`], bob at `bob_port` of his IP.
fn call(call_id: &str, t_us: u64, bob_port: u16) -> Vec<Datagram> {
    vec![
        dg(t_us, ALICE_SIP, BOB_SIP, &invite(call_id, &sdp("alice", "192.0.2.10", 49170))),
        dg(t_us + 1_000, BOB_SIP, ALICE_SIP, &ok(call_id, &sdp("bob", "198.51.100.20", bob_port))),
    ]
}

fn rtp(ssrc: u32, seq: u16, payload_type: u8, marker: bool) -> Vec<u8> {
    let header = RtpHeader {
        marker,
        payload_type: PayloadType::new(payload_type).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(160 * u32::from(seq)),
        ssrc: Ssrc::new(ssrc),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = [0u8; 256];
    let len = header.write(&[0xd5; 160], &mut buf).unwrap();
    buf[..len].to_vec()
}

fn receiver_report(ssrc: u32) -> Vec<u8> {
    let mut buf = [0u8; 64];
    let len = write_receiver_report(Ssrc::new(ssrc), &[], &mut buf).unwrap();
    buf[..len].to_vec()
}

fn read(datagrams: &[Datagram]) -> Flows {
    build_flows(datagrams, &FlowConfig::standard(ToolReading::plain_rfc()))
}

fn flow(from: &str, to: &str, ssrc: u32) -> Flow {
    Flow { from: at(from), to: at(to), ssrc: Ssrc::new(ssrc) }
}

/// One call's signalling at 1 s, then three RTP packets alice to bob, two
/// bob to alice, a receiver report from alice's RTCP port to bob's, a
/// datagram on bob's RTP address that is neither RTP nor RTCP, and one
/// between two addresses no description states.
fn one_call() -> Vec<Datagram> {
    let mut datagrams = call("media-1", 1_000_000, 5004);
    let packets = [
        (1_100_000, ALICE_RTP, BOB_RTP, rtp(ALICE_SSRC, 1, 8, true)),
        (1_100_500, BOB_RTP, ALICE_RTP, rtp(BOB_SSRC, 7, 8, true)),
        (1_120_000, ALICE_RTP, BOB_RTP, rtp(ALICE_SSRC, 2, 8, false)),
        (1_120_500, BOB_RTP, ALICE_RTP, rtp(BOB_SSRC, 8, 8, false)),
        (1_130_000, ALICE_RTCP, BOB_RTCP, receiver_report(ALICE_SSRC)),
        (1_135_000, "192.0.2.10:49170", BOB_RTP, vec![0x00, 0x01, 0x00, 0x00]),
        (1_140_000, ALICE_RTP, BOB_RTP, rtp(ALICE_SSRC, 3, 8, false)),
        (1_150_000, "192.0.2.10:6000", "198.51.100.20:6002", rtp(ALICE_SSRC, 4, 8, false)),
    ];
    datagrams.extend(packets.iter().map(|(t, src, dst, bytes)| dg(*t, src, dst, bytes)));
    datagrams
}

#[test]
fn a_datagram_to_or_from_a_stated_address_is_a_media_record_in_flight() {
    let flows = read(&one_call());
    let records = flows.media.trace().records();
    let kinds: Vec<(u64, &str)> = records
        .iter()
        .map(|r| {
            let kind = match r.seen.packet {
                Packet::Rtp(_) => "rtp",
                Packet::Rtcp(_) => "rtcp",
                Packet::Unreadable { .. } => "unreadable",
            };
            (flows.media.at_us(r.stamp).unwrap(), kind)
        })
        .collect();
    assert_eq!(
        kinds,
        [
            (1_100_000, "rtp"),
            (1_100_500, "rtp"),
            (1_120_000, "rtp"),
            (1_120_500, "rtp"),
            (1_130_000, "rtcp"),
            (1_135_000, "unreadable"),
            (1_140_000, "rtp"),
        ],
        "the datagram between unstated addresses is no media"
    );
    assert!(records.iter().all(|r| r.fate == Fate::InFlight));
    assert!(records.iter().all(|r| r.at_ms == flows.media.at_us(r.stamp).unwrap() / 1_000));
    assert!(records.windows(2).all(|w| w[0].stamp < w[1].stamp));
    assert_eq!(flows.stats.non_sip, 8, "every datagram that is no SIP is still counted so");
    assert_eq!(flows.stats.sip_messages, 2);
    let Packet::Rtp(first) = records[0].seen.packet else { panic!("an RTP packet first") };
    assert_eq!((first.seq, first.payload_len, first.marker), (Seq::new(1), 160, true));
}

#[test]
fn a_flow_is_attached_to_the_description_in_force_that_states_its_destination() {
    let mut datagrams = one_call();
    datagrams.push(dg(1_160_000, "203.0.113.9:7000", BOB_RTP, &rtp(0x0e1, 1, 8, false)));
    datagrams.push(dg(1_170_000, ALICE_RTP, "203.0.113.9:7002", &rtp(ALICE_SSRC, 5, 8, false)));
    let flows = read(&datagrams);
    let media = &flows.media;
    let statement = |a: Attachment| &media.statements()[a.statement];
    let to_bob = media.attachment(&flow(ALICE_RTP, BOB_RTP, ALICE_SSRC)).unwrap();
    let to_alice = media.attachment(&flow(BOB_RTP, ALICE_RTP, BOB_SSRC)).unwrap();
    let rtcp = media.attachment(&flow(ALICE_RTCP, BOB_RTCP, ALICE_SSRC)).unwrap();
    assert_eq!(to_bob.announced_by, AnnouncedBy::Both);
    assert_eq!(to_alice.announced_by, AnnouncedBy::Both);
    assert_eq!(rtcp.announced_by, AnnouncedBy::Both);
    assert_eq!((statement(to_bob).msg, statement(to_bob).author), (1, Some(Author::Callee)));
    assert_eq!((statement(to_alice).msg, statement(to_alice).author), (0, Some(Author::Caller)));
    assert_eq!(statement(rtcp).msg, 1, "bob's description states his RTCP port, the one above");
    assert_eq!((statement(to_bob).leg, statement(to_bob).hop), (0, 0));

    let unstated_source = media.attachment(&flow("203.0.113.9:7000", BOB_RTP, 0x0e1)).unwrap();
    assert_eq!(unstated_source.announced_by, AnnouncedBy::Destination);
    assert_eq!(statement(unstated_source).msg, 1);
    let unstated_destination =
        media.attachment(&flow(ALICE_RTP, "203.0.113.9:7002", ALICE_SSRC)).unwrap();
    assert_eq!(unstated_destination.announced_by, AnnouncedBy::Source);
    assert_eq!(statement(unstated_destination).msg, 0);
}

/// `message` with each of `swaps` replaced.
fn rewritten(message: &[u8], swaps: &[(&str, &str)]) -> Vec<u8> {
    let text = String::from_utf8(message.to_vec()).unwrap();
    swaps.iter().fold(text, |text, (from, to)| text.replace(from, to)).into_bytes()
}

/// `ssrc`'s packet `seq` from `src` to `dst` at `t_us`.
fn packet(t_us: u64, src: &str, dst: &str, ssrc: u32, seq: u16) -> Datagram {
    dg(t_us, src, dst, &rtp(ssrc, seq, 8, seq == 1))
}

/// The one call of `datagrams`, screened: each stream's flow and verdict.
fn screened(datagrams: &[Datagram]) -> (Flows, Vec<(Flow, StreamScreening)>, Signalled) {
    let flows = read(datagrams);
    let [group] = &flows.groups[..] else { panic!("one call: {:?}", flows.groups) };
    let call = flows.media.call(group, DEFAULT_GAP_MS);
    let screening = flows.media.screen(&flows.legs, group, &call);
    let verdicts =
        call.streams.iter().map(|s| s.view.flow).zip(screening.streams.iter().cloned()).collect();
    let signalled = screening.signalled;
    (flows, verdicts, signalled)
}

/// The INVITE of `invite`'s dialog in transaction `cseq`, alice's: a
/// re-INVITE.
fn reinvite(call_id: &str, cseq: u32, body: &str) -> Vec<u8> {
    let cseq = format!("CSeq: {cseq} INVITE");
    let to = "To: <sip:bob@198.51.100.20>;tag=callee\r\n";
    rewritten(
        &invite(call_id, body),
        &[("To: <sip:bob@198.51.100.20>\r\n", to), ("CSeq: 1 INVITE", &cseq)],
    )
}

/// The re-INVITE of `invite`'s dialog that bob's end sends in its own
/// transaction 1.
fn callee_reinvite(call_id: &str, body: &str) -> Vec<u8> {
    rewritten(
        &invite(call_id, body),
        &[
            ("From: <sip:alice@192.0.2.10>;tag=caller", "From: <sip:bob@198.51.100.20>;tag=callee"),
            ("To: <sip:bob@198.51.100.20>\r\n", "To: <sip:alice@192.0.2.10>;tag=caller\r\n"),
        ],
    )
}

/// Alice's 200 to [`callee_reinvite`].
fn callee_reinvite_ok(call_id: &str, body: &str) -> Vec<u8> {
    rewritten(
        &ok(call_id, body),
        &[
            ("From: <sip:alice@192.0.2.10>;tag=caller", "From: bob"),
            ("To: <sip:bob@198.51.100.20>;tag=callee", "To: <sip:alice@192.0.2.10>;tag=caller"),
            ("From: bob", "From: <sip:bob@198.51.100.20>;tag=callee"),
        ],
    )
}

/// The response `status` to transaction `cseq` of `invite`'s dialog,
/// bob's, carrying `body`.
fn response(call_id: &str, cseq: u32, status: &str, body: &str) -> Vec<u8> {
    let cseq = format!("CSeq: {cseq} INVITE");
    let typed = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    rewritten(
        &ok(call_id, body),
        &[
            ("CSeq: 1 INVITE", &cseq),
            ("SIP/2.0 200 OK", status),
            ("Content-Type: application/sdp\r\n", typed),
        ],
    )
}

/// `ssrc`'s packets 1 to `count`, 20 ms apart from `t_us`, from `src` to
/// `dst`.
fn talk(t_us: u64, src: &str, dst: &str, ssrc: u32, count: u16) -> Vec<Datagram> {
    (1..=count).map(|seq| packet(t_us + 20_000 * u64::from(seq - 1), src, dst, ssrc, seq)).collect()
}

/// An element at 203.0.113.1 keeps the Call-ID, changes the tags and
/// states its own media addresses on each side: one leg, two hops, four
/// descriptions.
#[test]
fn an_element_keeping_the_call_id_attaches_each_side_to_its_hop_and_its_own_caller() {
    let element_sip = "203.0.113.1:5060";
    let element_out = "203.0.113.1:5070";
    let (side_a, side_b) = ("203.0.113.1:30000", "203.0.113.1:30002");
    let toward_bob = [("tag=caller", "tag=element-b")];
    let toward_alice = [("tag=callee", "tag=element-a")];
    let invite_in = invite("kept-1", &sdp("alice", "192.0.2.10", 49170));
    let invite_out =
        rewritten(&invite("kept-1", &sdp("element", "203.0.113.1", 30002)), &toward_bob);
    let ok_out = rewritten(&ok("kept-1", &sdp("bob", "198.51.100.20", 5004)), &toward_bob);
    let ok_in = rewritten(&ok("kept-1", &sdp("element", "203.0.113.1", 30000)), &toward_alice);
    let mut datagrams = vec![
        dg(1_000_000, ALICE_SIP, element_sip, &invite_in),
        dg(1_001_000, element_out, BOB_SIP, &invite_out),
        dg(1_002_000, BOB_SIP, element_out, &ok_out),
        dg(1_003_000, element_sip, ALICE_SIP, &ok_in),
    ];
    let packets = [
        (1_100_000, ALICE_RTP, side_a, ALICE_SSRC),
        (1_100_100, side_b, BOB_RTP, ALICE_SSRC),
        (1_100_200, BOB_RTP, side_b, BOB_SSRC),
        (1_100_300, side_a, ALICE_RTP, BOB_SSRC),
    ];
    datagrams.extend(
        packets.iter().map(|(t, src, dst, ssrc)| dg(*t, src, dst, &rtp(*ssrc, 1, 8, true))),
    );
    let flows = read(&datagrams);
    assert_eq!(flows.legs.len(), 1, "one Call-ID");
    assert_eq!(flows.legs[0].hops.len(), 2);
    let seen: Vec<(usize, usize, Option<Author>, AnnouncedBy)> = packets
        .iter()
        .map(|(_, src, dst, ssrc)| {
            let attachment = flows.media.attachment(&flow(src, dst, *ssrc)).unwrap();
            let statement = &flows.media.statements()[attachment.statement];
            (statement.msg, statement.hop, statement.author, attachment.announced_by)
        })
        .collect();
    assert_eq!(
        seen,
        [
            (3, 0, Some(Author::Callee), AnnouncedBy::Both),
            (2, 1, Some(Author::Callee), AnnouncedBy::Both),
            (1, 1, Some(Author::Caller), AnnouncedBy::Both),
            (0, 0, Some(Author::Caller), AnnouncedBy::Both),
        ],
        "each side's flows on its own hop; the element is the caller of the hop it dials"
    );
}

#[test]
fn a_reused_address_attaches_each_flow_to_the_call_that_stated_it_last_before_it() {
    let mut datagrams = call("media-early", 1_000_000, 5004);
    datagrams.extend(call("media-late", 100_000_000, 5004));
    datagrams.push(dg(2_000_000, ALICE_RTP, BOB_RTP, &rtp(ALICE_SSRC, 1, 8, true)));
    datagrams.push(dg(101_000_000, ALICE_RTP, BOB_RTP, &rtp(0x5eed, 1, 8, true)));
    datagrams.push(dg(500_000, ALICE_RTP, BOB_RTP, &rtp(0xea51, 1, 8, true)));
    let flows = read(&datagrams);
    let leg_of = |ssrc| {
        let attachment = flows.media.attachment(&flow(ALICE_RTP, BOB_RTP, ssrc)).unwrap();
        flows.legs[flows.media.statements()[attachment.statement].leg].call_id.as_str()
    };
    assert_eq!(leg_of(ALICE_SSRC), "media-early");
    assert_eq!(leg_of(0x5eed), "media-late");
    assert_eq!(leg_of(0xea51), "media-early", "before any description, the first one stated");
}

#[test]
fn a_copy_the_capture_saw_twice_is_kept_once_and_counted_on_its_flow() {
    let mut datagrams = call("media-dups", 1_000_000, 5004);
    let packet = rtp(ALICE_SSRC, 1, 8, true);
    datagrams.push(dg(1_100_000, ALICE_RTP, BOB_RTP, &packet));
    datagrams.push(dg(1_100_040, ALICE_RTP, BOB_RTP, &packet));
    let other_probe = Datagram { probe: 1, ..dg(1_130_000, ALICE_RTP, BOB_RTP, &packet) };
    datagrams.push(other_probe);
    let doubled = rtp(ALICE_SSRC, 2, 8, false);
    datagrams.push(dg(1_120_000, ALICE_RTP, BOB_RTP, &doubled));
    datagrams.push(dg(1_135_000, ALICE_RTP, BOB_RTP, &doubled));
    datagrams.push(dg(1_900_000, ALICE_RTP, BOB_RTP, &packet));
    let garbage = [0u8; 4];
    datagrams.push(dg(1_950_000, ALICE_RTP, BOB_RTP, &garbage));
    datagrams.push(dg(1_950_010, ALICE_RTP, BOB_RTP, &garbage));
    let flows = read(&datagrams);
    let kept: Vec<u64> =
        flows.media.trace().records().iter().map(|r| flows.media.at_us(r.stamp).unwrap()).collect();
    assert_eq!(
        kept,
        [1_100_000, 1_120_000, 1_900_000, 1_950_000],
        "a copy within the window by either probe is the capture's; one past it is a packet"
    );
    assert_eq!(flows.media.capture_dups(&flow(ALICE_RTP, BOB_RTP, ALICE_SSRC)), 3);
    assert_eq!(flows.media.unreadable_dups(), 1);
}

#[test]
fn a_call_reads_its_own_streams_with_the_telephone_event_type_it_binds() {
    let mut datagrams = one_call();
    datagrams.push(dg(1_141_000, ALICE_RTP, BOB_RTP, &rtp(ALICE_SSRC, 4, EVENT_TYPE, true)));
    datagrams.push(dg(1_400_000, ALICE_RTP, BOB_RTP, &rtp(ALICE_SSRC, 5, 8, false)));
    datagrams.extend(call("media-other", 50_000_000, 6004));
    datagrams.push(dg(50_100_000, ALICE_RTP, "198.51.100.20:6004", &rtp(0x07e5, 1, 8, true)));
    let flows = read(&datagrams);
    assert_eq!(flows.groups.len(), 2);
    let first = flows.media.call(&flows.groups[0], 100);
    let flows_of: Vec<Flow> = first.streams.iter().map(|s| s.view.flow).collect();
    assert_eq!(
        flows_of,
        [flow(ALICE_RTP, BOB_RTP, ALICE_SSRC), flow(BOB_RTP, ALICE_RTP, BOB_SSRC)],
        "the RTCP flow and the other call's stream are no stream of this call"
    );
    let to_bob = &first.streams[0];
    assert_eq!(to_bob.telephone_event, PayloadType::new(EVENT_TYPE));
    let kinds: Vec<StreamEventKind> = to_bob.view.events.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [
            StreamEventKind::Start,
            StreamEventKind::TelephoneEvent { timestamp: Timestamp::new(640) },
            StreamEventKind::Gap { silent_ms: 259 },
            StreamEventKind::Stop,
        ]
    );
    assert_eq!(first.trace.records().len(), 9, "its RTP, its RTCP and its unreadable datagram");
    let second = flows.media.call(&flows.groups[1], 100);
    let other: Vec<Flow> = second.streams.iter().map(|s| s.view.flow).collect();
    assert_eq!(other, [flow(ALICE_RTP, "198.51.100.20:6004", 0x07e5)]);
}

#[test]
fn a_capture_whose_signalling_states_no_media_keeps_none() {
    let mut datagrams = one_call();
    for d in datagrams.iter_mut().take(2) {
        let text = String::from_utf8(d.payload.clone()).unwrap();
        let (head, _) = text.split_once("Content-Type").unwrap();
        d.payload = format!("{head}Content-Length: 0\r\n\r\n").into_bytes();
    }
    let flows = read(&datagrams);
    assert!(flows.media.trace().is_empty());
    assert!(flows.media.statements().is_empty());
    assert_eq!((flows.stats.sip_messages, flows.stats.non_sip), (2, 8));
}
