//! The listener: what a stream sends, read back as PCM, events and
//! per-source reception; RTCP on either flow; and its bounds.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_player_core::{
    mulaw_decode, Flow, HeardEvent, Limits, ListenConfig, Listener, Packet, ReportConfig, RtcpStep,
    Script, Stream, StreamConfig, ToneEvent, Verb,
};
use rtp_wire::rtcp::{write_sender_report, NtpTime, SenderInfo};
use rtp_wire::{PayloadType, RtpHeader, RtpPacket, Seq, Ssrc, TelephoneEvent, Timestamp};

use crate::wire::{ms, run, SEED};

const FAR: &str = "192.0.2.10:49170";
const OTHER: &str = "192.0.2.10:49171";

fn far() -> SocketAddr {
    FAR.parse().unwrap()
}

/// Every μ-law level, each of which a μ-law stream sends unchanged.
fn levels() -> Vec<i16> {
    (0..=u8::MAX).map(mulaw_decode).cycle().take(640).collect()
}

/// An RTP packet of payload type 0 from `ssrc`, number `seq`, at tick
/// `timestamp`, of `payload`.
fn rtp(ssrc: u32, seq: u16, timestamp: u32, payload: &[u8]) -> Vec<u8> {
    rtp_of(0, ssrc, seq, timestamp, payload)
}

/// [`rtp`] of payload type `payload_type`.
pub(crate) fn rtp_of(
    payload_type: u8,
    ssrc: u32,
    seq: u16,
    timestamp: u32,
    payload: &[u8],
) -> Vec<u8> {
    let header = RtpHeader {
        marker: false,
        payload_type: PayloadType::new(payload_type).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(timestamp),
        ssrc: Ssrc::new(ssrc),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = vec![0; 12 + payload.len()];
    header.write(payload, &mut buf).unwrap();
    buf
}

#[test]
fn what_a_stream_sends_a_listener_hears() {
    let mut s = Stream::new(StreamConfig::default(), SEED, Duration::ZERO).unwrap();
    let script = Script::say(levels())
        .then(Verb::Event(ToneEvent::new(5, ms(50), 10).unwrap()))
        .then(Verb::Say(levels()));
    let play = s.play(script, Duration::ZERO);
    let mut listener = Listener::new(ListenConfig::default());
    for packet in run(&mut s, play, Duration::ZERO) {
        listener.on_datagram(packet.at, Flow::Rtp, far(), &packet.bytes);
    }
    let heard = listener.heard();
    assert_eq!(heard.pcm, [levels(), levels()].concat(), "μ-law levels are sent unchanged");
    let five = HeardEvent {
        ssrc: s.ssrc(),
        event: 5,
        volume: 10,
        at: ms(100),
        start: heard.events[0].start,
        duration: 400,
        ended: true,
    };
    let after = s.began(play).unwrap().timestamp.distance(five.start);
    assert_eq!(after, 4 * 160, "it started where the levels ended");
    assert_eq!(heard.events, [five], "one event, its final packet heard three times");
    assert_eq!((heard.packets, heard.sources.clone()), (4 + 5 + 4, vec![far()]));
    let [stream] = &heard.streams[..] else { panic!("one source: {:?}", heard.streams) };
    assert_eq!(stream.ssrc, s.ssrc());
    assert_eq!((stream.expected, stream.received, stream.restarts), (13, 13, 0));
    assert_eq!(stream.talkspurts, 2, "the say, and the say after the event");
    assert_eq!((heard.unread, heard.unknown_payload, heard.refused_sources), (0, 0, 0));
}

#[test]
fn a_long_event_is_heard_as_one_event_across_its_segments() {
    let mut s = Stream::new(StreamConfig::default(), SEED, Duration::ZERO).unwrap();
    let tone = ToneEvent::new(1, ms(10_000), 20).unwrap();
    let play = s.play(Script::new().then(Verb::Event(tone)), Duration::ZERO);
    let mut listener = Listener::new(ListenConfig::default());
    for packet in run(&mut s, play, Duration::ZERO) {
        listener.on_datagram(packet.at, Flow::Rtp, far(), &packet.bytes);
    }
    let heard = listener.heard();
    let one = HeardEvent {
        ssrc: s.ssrc(),
        event: 1,
        volume: 20,
        at: ms(20),
        start: heard.events[0].start,
        duration: 80_000,
        ended: true,
    };
    assert_eq!(heard.events, [one]);
}

#[test]
fn a_flood_of_ssrcs_keeps_the_bounded_number_of_sources() {
    let limits = Limits { sources: 16, ..Limits::default() };
    let mut listener = Listener::new(ListenConfig { limits, ..ListenConfig::default() });
    for ssrc in 0..100 {
        listener.on_datagram(ms(0), Flow::Rtp, far(), &rtp(ssrc, 1, 0, &[0xff; 160]));
    }
    let heard = listener.heard();
    assert_eq!(heard.packets, 100, "every datagram is counted");
    assert_eq!(heard.streams.len(), 16);
    assert_eq!(heard.refused_sources, 84);
    assert_eq!(heard.pcm.len(), 16 * 160, "a refused source is not decoded");
}

#[test]
fn decoded_pcm_past_its_bound_is_counted_not_kept() {
    let limits = Limits { pcm_samples: 200, ..Limits::default() };
    let mut listener = Listener::new(ListenConfig { limits, ..ListenConfig::default() });
    listener.on_datagram(ms(0), Flow::Rtp, far(), &rtp(7, 1, 0, &[0xff; 160]));
    listener.on_datagram(ms(20), Flow::Rtp, far(), &rtp(7, 2, 160, &[0xff; 160]));
    let heard = listener.heard();
    assert_eq!((heard.pcm.len(), heard.pcm_dropped), (200, 120));
}

#[test]
fn rtcp_is_read_on_either_flow_and_counted_on_its_own() {
    let reports =
        Some(ReportConfig { interval: ms(5000), cname: "bob@198.51.100.20".into(), limit: None });
    let config = StreamConfig { reports, ..StreamConfig::default() };
    let mut s = Stream::new(config, SEED, Duration::ZERO).unwrap();
    let play = s.play(Script::say(vec![0; 160]), Duration::ZERO);
    let rtp_packet = run(&mut s, play, Duration::ZERO).remove(0);
    let RtcpStep::Send(report) = s.next_rtcp(ms(5000), &[]) else { panic!("a report is due") };
    let RtcpStep::Send(bye) = s.goodbye(ms(6000), &[]) else { panic!("a goodbye is due") };

    let mut listener = Listener::new(ListenConfig::default());
    listener.on_datagram(ms(0), Flow::Rtp, far(), &rtp_packet.bytes);
    listener.on_datagram(ms(5000), Flow::Rtcp, OTHER.parse().unwrap(), &report);
    listener.on_datagram(ms(6000), Flow::Rtp, far(), &bye);
    let heard = listener.heard();
    assert_eq!(
        (heard.packets, heard.sources.clone()),
        (2, vec![far()]),
        "the RTP flow's datagrams"
    );
    assert_eq!((heard.rtcp.packets, heard.rtcp.sources.clone()), (1, vec![OTHER.parse().unwrap()]));
    assert_eq!((heard.rtcp.sender_reports, heard.rtcp.goodbyes), (2, 1));
    let [stream] = &heard.streams[..] else { panic!("one source: {:?}", heard.streams) };
    assert_eq!(stream.cname.as_deref(), Some("bob@198.51.100.20"));
    assert_eq!(stream.sender.map(|info| info.packet_count), Some(1));
    assert!(stream.said_goodbye);
}

#[test]
fn a_datagram_neither_rtp_nor_rtcp_is_counted_unread() {
    let mut listener = Listener::new(ListenConfig::default());
    listener.on_datagram(ms(0), Flow::Rtp, far(), &[0x00; 10]);
    listener.on_datagram(ms(0), Flow::Rtp, far(), &[0x80, 0x00, 0x00]);
    listener.on_datagram(ms(0), Flow::Rtcp, far(), &rtp(1, 1, 0, &[0xff; 4]));
    listener.on_datagram(ms(0), Flow::Rtp, far(), &[0x80; 172]);
    let heard = listener.heard();
    assert_eq!(heard.unread, 3, "junk, a short header, and RTP on the RTCP flow");
    assert_eq!(heard.pcm.len(), 160, "0x80 octets are an RTP packet of payload type 0");
    assert_eq!((heard.packets, heard.bytes), (3, 10 + 3 + 172));
}

/// RFC 3550 appendix A.8 by hand: transits of 0, 0, 80 and 0 ticks move the
/// estimate by 80/16 to 5, then by (80 - 5)/16 to 9.6875, reported as 9.
#[test]
fn a_report_block_states_the_interarrival_jitter() {
    let mut listener = Listener::new(ListenConfig::default());
    for (n, arrival_ms) in [(0u16, 0u64), (1, 20), (2, 50), (3, 60)] {
        let packet = rtp(4, n, 160 * u32::from(n), &[0xff; 160]);
        listener.on_datagram(ms(arrival_ms), Flow::Rtp, far(), &packet);
    }
    let blocks = listener.report_blocks(ms(100));
    assert_eq!(blocks.iter().map(|b| b.jitter).collect::<Vec<_>>(), [9]);
}

/// RFC 4733 §2.5.2.2 has the jitter computed over every packet, and RFC 3550
/// appendix A.8 by hand: two audio packets on time, then three event packets
/// of one timestamp, 20 ms apart, have transits of 0, 0, 0, 160 and 320
/// ticks; the estimate moves by 160/16 to 10, then by (160 - 10)/16 to
/// 19.375, reported as 19.
#[test]
fn a_report_block_states_the_jitter_of_the_event_packets_too() {
    let mut listener = Listener::new(ListenConfig::default());
    listener.on_datagram(ms(0), Flow::Rtp, far(), &rtp(4, 0, 0, &[0xff; 160]));
    listener.on_datagram(ms(20), Flow::Rtp, far(), &rtp(4, 1, 160, &[0xff; 160]));
    for (n, duration) in [(2u16, 160u16), (3, 320), (4, 480)] {
        let block = TelephoneEvent { event: 1, end: false, volume: 10, duration };
        let packet = rtp_of(101, 4, n, 320, &block.to_bytes().unwrap());
        listener.on_datagram(ms(40 + 20 * (u64::from(n) - 2)), Flow::Rtp, far(), &packet);
    }
    let blocks = listener.report_blocks(ms(100));
    assert_eq!(blocks.iter().map(|b| b.jitter).collect::<Vec<_>>(), [19]);
}

/// The packets `script` makes a fresh stream send from the origin.
fn sent(script: Script) -> (Ssrc, Vec<Packet>) {
    let mut s = Stream::new(StreamConfig::default(), SEED, Duration::ZERO).unwrap();
    let play = s.play(script, Duration::ZERO);
    (s.ssrc(), run(&mut s, play, Duration::ZERO))
}

fn code_of(packet: &Packet) -> (u8, bool) {
    let rtp = RtpPacket::parse(&packet.bytes).unwrap();
    let block = TelephoneEvent::parse_all(rtp.payload()).unwrap().next().unwrap();
    (block.event, block.end)
}

fn heard_from(packets: &[Packet]) -> Listener {
    let mut listener = Listener::new(ListenConfig::default());
    for p in packets {
        listener.on_datagram(p.at, Flow::Rtp, far(), &p.bytes);
    }
    listener
}

#[test]
fn a_late_final_of_an_ended_event_is_not_heard_as_a_new_event() {
    let a = ToneEvent::new(1, ms(40), 10).unwrap();
    let b = ToneEvent::new(2, ms(40), 10).unwrap();
    let (ssrc, mut packets) = sent(Script::new().then(Verb::Event(a)).then(Verb::Event(b)));
    let first_b = packets.iter().position(|p| code_of(p).0 == 2).unwrap();
    assert_eq!(code_of(&packets[first_b - 1]), (1, true), "the last of the event before's finals");
    packets.swap(first_b - 1, first_b);
    let heard = heard_from(&packets).heard();
    let one = HeardEvent {
        ssrc,
        event: 1,
        volume: 10,
        at: ms(20),
        start: heard.events[0].start,
        duration: 320,
        ended: true,
    };
    let two = HeardEvent { event: 2, at: ms(120), start: heard.events[1].start, ..one };
    assert_eq!(heard.events, [one, two], "two events, one final of the first heard late");
    assert_eq!(heard.stale_event_reports, 1, "the late final, ignored");
}

#[test]
fn a_late_update_of_an_earlier_event_not_ended_updates_it() {
    let a = ToneEvent::new(1, ms(60), 10).unwrap();
    let b = ToneEvent::new(2, ms(40), 10).unwrap();
    let (ssrc, packets) = sent(Script::new().then(Verb::Event(a)).then(Verb::Event(b)));
    let mut kept: Vec<Packet> = packets.into_iter().filter(|p| code_of(p) != (1, true)).collect();
    let first_b = kept.iter().position(|p| code_of(p).0 == 2).unwrap();
    kept.swap(first_b - 1, first_b);
    let heard = heard_from(&kept).heard();
    let one = HeardEvent {
        ssrc,
        event: 1,
        volume: 10,
        at: ms(20),
        start: heard.events[0].start,
        duration: 320,
        ended: false,
    };
    let two =
        HeardEvent { event: 2, at: ms(140), start: heard.events[1].start, ended: true, ..one };
    assert_eq!(heard.events, [one, two], "the first's finals lost, its last update late");
    assert_eq!(heard.stale_event_reports, 0);
}

#[test]
fn a_report_block_states_the_loss_and_the_last_sr_heard() {
    let mut listener = Listener::new(ListenConfig::default());
    for n in (0..10u16).filter(|n| *n != 5) {
        let at = ms(u64::from(n) * 20);
        listener.on_datagram(
            at,
            Flow::Rtp,
            far(),
            &rtp(9, 100 + n, 160 * u32::from(n), &[0xff; 160]),
        );
    }
    let ntp = NtpTime { seconds: 0x0001_0002, fraction: 0x0003_0004 };
    let info =
        SenderInfo { ntp, rtp_timestamp: Timestamp::new(1600), packet_count: 9, octet_count: 1440 };
    let mut report = vec![0; 28];
    write_sender_report(Ssrc::new(9), &info, &[], &mut report).unwrap();
    listener.on_datagram(ms(1000), Flow::Rtcp, far(), &report);

    let blocks = listener.report_blocks(ms(1500));
    let [block] = &blocks[..] else { panic!("the source that sent RTP: {blocks:?}") };
    assert_eq!(block.ssrc, Ssrc::new(9));
    assert_eq!((block.cumulative_lost, block.fraction_lost), (1, 25), "1 of 10, 25/256");
    assert_eq!(block.extended_highest_seq, 109);
    assert_eq!(block.jitter, 0, "every packet arrived on its timestamp's time");
    assert_eq!(block.last_sr, 0x0002_0003, "the middle 32 bits of the SR's NTP time");
    assert_eq!(block.delay_since_last_sr, 0x8000, "half a second in 1/65536 s");
    assert!(listener.report_blocks(ms(2000)).is_empty(), "nothing heard since");
}

#[test]
fn a_heard_event_s_debug_states_all_but_its_code() {
    let heard = HeardEvent {
        ssrc: Ssrc::new(7),
        event: 233,
        volume: 10,
        at: ms(0),
        start: Timestamp::new(0),
        duration: 800,
        ended: true,
    };
    let shown = format!("{heard:?}");
    assert!(!shown.contains("233") && !shown.contains("event"), "{shown}");
    assert!(shown.contains("duration: 800") && shown.contains("ended: true"), "{shown}");
}
