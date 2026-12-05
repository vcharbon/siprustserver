//! The listener's tape: off by default; on, each G.711 packet heard kept
//! with the instant it was read, its source, sequence number, timestamp,
//! payload type and marker, and its decoded samples, never
//! an event or an opaque frame, within its bounds, what passes them
//! counted.

use std::net::SocketAddr;
use std::time::Duration;

use proptest::collection::vec;
use proptest::prelude::*;
use rtp_player_core::{
    mulaw_decode, Codec, Flow, Limits, ListenConfig, Listener, Script, Stream, StreamConfig,
    ToneEvent, Verb,
};
use rtp_wire::RtpPacket;

use crate::listen::rtp_of;
use crate::wire::{ms, run, SEED};

fn far() -> SocketAddr {
    "192.0.2.40:49180".parse().unwrap()
}

fn taping(limits: Limits) -> Listener {
    Listener::new(ListenConfig { limits, tape: true, ..ListenConfig::default() })
}

/// What a PCMU stream sends of `script`, as datagrams.
fn sent(config: StreamConfig, script: Script) -> Vec<Vec<u8>> {
    let mut s = Stream::new(config, SEED, Duration::ZERO).unwrap();
    let play = s.play(script, Duration::ZERO);
    run(&mut s, play, Duration::ZERO).into_iter().map(|p| p.bytes).collect()
}

fn heard_by(listener: &mut Listener, datagrams: &[Vec<u8>]) {
    for (n, datagram) in datagrams.iter().enumerate() {
        listener.on_datagram(ms(n as u64 * 20), Flow::Rtp, far(), datagram);
    }
}

#[test]
fn a_listener_keeps_no_tape_unless_asked() {
    let mut listener = Listener::new(ListenConfig::default());
    heard_by(&mut listener, &sent(StreamConfig::default(), Script::say(vec![900; 480])));
    let heard = listener.heard();
    assert_eq!(heard.pcm.len(), 480);
    assert_eq!((heard.tape.packets.len(), heard.tape.samples, heard.tape.dropped), (0, 0, 0));
}

type Kept = (Duration, u32, u16, u32, u8, bool, Vec<i16>);

#[test]
fn each_g711_packet_heard_is_kept_with_its_instant_header_and_samples_and_no_event() {
    let script = Script::say(vec![900; 320])
        .then(Verb::Event(ToneEvent::new(4, ms(40), 10).unwrap()))
        .then(Verb::Say(vec![-900; 160]));
    let datagrams = sent(StreamConfig::default(), script);
    let mut listener = taping(Limits::default());
    heard_by(&mut listener, &datagrams);
    let audio: Vec<Kept> = datagrams
        .iter()
        .enumerate()
        .map(|(n, d)| (ms(n as u64 * 20), RtpPacket::parse(d).unwrap()))
        .filter(|(_, p)| p.payload_type().get() == 0)
        .map(|(at, p)| {
            let samples = p.payload().iter().map(|o| mulaw_decode(*o)).collect();
            let (ssrc, seq, timestamp) = (p.ssrc().get(), p.seq().get(), p.timestamp().get());
            (at, ssrc, seq, timestamp, 0, p.marker(), samples)
        })
        .collect();
    let taped: Vec<Kept> = listener
        .heard()
        .tape
        .packets
        .into_iter()
        .map(|p| {
            let (ssrc, seq, timestamp) = (p.ssrc.get(), p.seq.get(), p.timestamp.get());
            (p.at, ssrc, seq, timestamp, p.payload_type, p.marker, p.samples)
        })
        .collect();
    assert_eq!(audio.len(), 3, "the events' packets are not audio");
    let markers: Vec<bool> = audio.iter().map(|kept| kept.5).collect();
    assert_eq!(markers, [true, false, true], "audio after an event starts a talkspurt");
    assert_eq!(taped, audio);
    assert_eq!(listener.heard().tape.samples, 480);
}

#[test]
fn the_tape_taken_leaves_an_empty_one_and_the_rest_heard_in_place() {
    let mut listener = taping(Limits::default());
    heard_by(&mut listener, &sent(StreamConfig::default(), Script::say(vec![900; 480])));
    let taken = listener.take_tape();
    assert_eq!((taken.packets.len(), taken.samples), (3, 480));
    let heard = listener.heard();
    assert_eq!((heard.tape.packets.len(), heard.tape.samples, heard.pcm.len()), (0, 0, 480));
    assert_eq!(listener.take_tape().packets.len(), 0);
}

#[test]
fn an_a_law_packet_is_kept_decoded_as_a_law() {
    let datagram = rtp_of(8, 7, 1, 160, &[0xd5, 0x55]);
    let mut listener = taping(Limits::default());
    heard_by(&mut listener, &[datagram]);
    let tape = listener.heard().tape;
    let decoded: Vec<i16> = [0xd5, 0x55].iter().map(|o| rtp_player_core::alaw_decode(*o)).collect();
    assert_eq!(tape.packets[0].samples, decoded);
    assert_eq!(tape.packets[0].payload_type, 8);
    assert_ne!(decoded, [0xd5, 0x55].iter().map(|o| mulaw_decode(*o)).collect::<Vec<i16>>());
}

#[test]
fn an_opaque_g729_stream_is_never_taped() {
    let config = StreamConfig { codec: Codec::G729Opaque, ..StreamConfig::default() };
    let datagrams = sent(config, Script::say(vec![900; 320]));
    let mut listener = taping(Limits::default());
    heard_by(&mut listener, &datagrams);
    let heard = listener.heard();
    assert_eq!(heard.unknown_payload, 2);
    assert_eq!((heard.tape.packets.len(), heard.tape.dropped), (0, 0));
}

#[test]
fn a_packet_past_either_bound_is_dropped_whole_and_counted() {
    let datagrams = sent(StreamConfig::default(), Script::say(vec![900; 800]));
    let by_packets = Limits { tape_packets: 2, ..Limits::default() };
    let mut listener = taping(by_packets);
    heard_by(&mut listener, &datagrams);
    let tape = listener.heard().tape;
    assert_eq!((tape.packets.len(), tape.samples, tape.dropped), (2, 320, 3));
    let by_samples = Limits { pcm_samples: 400, ..Limits::default() };
    let mut listener = taping(by_samples);
    heard_by(&mut listener, &datagrams);
    let heard = listener.heard();
    assert_eq!((heard.tape.packets.len(), heard.tape.samples, heard.tape.dropped), (2, 320, 3));
    assert_eq!((heard.pcm.len(), heard.pcm_dropped), (400, 400), "the PCM's bound is its own");
}

proptest! {
    #[test]
    fn a_flood_of_tiny_audio_packets_keeps_the_bounded_number(
        payloads in vec(vec(any::<u8>(), 0..3), 0..200),
    ) {
        let limits = Limits { tape_packets: 16, pcm_samples: 20, ..Limits::default() };
        let mut listener = taping(limits);
        let datagrams: Vec<Vec<u8>> = payloads
            .iter()
            .zip(0u16..)
            .map(|(payload, seq)| rtp_of(0, 9, seq, u32::from(seq), payload))
            .collect();
        heard_by(&mut listener, &datagrams);
        let tape = listener.heard().tape;
        let samples: usize = tape.packets.iter().map(|p| p.samples.len()).sum();
        prop_assert!(tape.packets.len() <= 16 && samples <= 20 && samples == tape.samples);
        let count = u64::try_from(tape.packets.len()).unwrap();
        prop_assert_eq!(count + tape.dropped, u64::try_from(datagrams.len()).unwrap());
    }
}
