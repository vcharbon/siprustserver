//! G.729's frame shape (RFC 3551 §4.5.6): payload type 18, one 10-octet
//! frame per 10 ms, the timestamp stepping by the samples a packet's frames
//! last, a silence sending nothing, a packet time holding no whole frame
//! refused, and a listener decoding none of it.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_player_core::{
    Codec, ConfigError, Flow, Heard, ListenConfig, Listener, Script, Stream, StreamConfig, Verb,
};

use crate::wire::{instants, markers, ms, run, seq_steps, timestamp_steps, Rtp, SEED};

fn g729(ptime_ms: u16) -> StreamConfig {
    StreamConfig { codec: Codec::G729Opaque, ptime_ms, ..StreamConfig::default() }
}

fn played(config: StreamConfig, script: Script) -> Vec<Rtp> {
    let mut s = Stream::new(config, SEED, Duration::ZERO).unwrap();
    let play = s.play(script, Duration::ZERO);
    run(&mut s, play, Duration::ZERO).iter().map(Rtp::of).collect()
}

#[test]
fn a_say_sends_two_ten_octet_frames_per_20_ms_packet_on_payload_type_18() {
    let packets = played(g729(20), Script::say(vec![0; 480]));
    assert_eq!(instants(&packets), [ms(0), ms(20), ms(40)]);
    assert_eq!(seq_steps(&packets), [0, 1, 2]);
    assert_eq!(timestamp_steps(&packets), [0, 160, 320]);
    assert_eq!(markers(&packets), [true, false, false]);
    for packet in &packets {
        assert_eq!(packet.payload_type, 18);
        assert_eq!(packet.payload, [0; 20]);
    }
}

#[test]
fn a_silence_sends_no_frame_and_the_next_talkspurt_is_marked_where_time_put_it() {
    let script =
        Script::say(vec![0; 160]).then(Verb::Silence(ms(100))).then(Verb::Say(vec![0; 160]));
    let packets = played(g729(20), script);
    assert_eq!(instants(&packets), [ms(0), ms(120)]);
    assert_eq!(seq_steps(&packets), [0, 1]);
    assert_eq!(timestamp_steps(&packets), [0, 160 + 800]);
    assert_eq!(markers(&packets), [true, true]);
}

#[test]
fn a_last_partial_frame_is_sent_whole() {
    let packets = played(g729(20), Script::say(vec![0; 200]));
    let lengths: Vec<usize> = packets.iter().map(|p| p.payload.len()).collect();
    assert_eq!(lengths, [20, 10]);
}

#[test]
fn a_packet_time_holding_no_whole_frame_is_refused() {
    let refused = Stream::new(g729(25), SEED, Duration::ZERO).err();
    assert_eq!(refused, Some(ConfigError::FrameTime { ptime_ms: 25, frame_samples: 80 }));
    assert!(Stream::new(g729(30), SEED, Duration::ZERO).is_ok());
    assert!(Stream::new(
        StreamConfig { ptime_ms: 25, ..StreamConfig::default() },
        SEED,
        Duration::ZERO
    )
    .is_ok());
}

#[test]
fn a_listener_counts_the_frames_as_a_payload_it_does_not_decode() {
    let mut s = Stream::new(g729(20), SEED, Duration::ZERO).unwrap();
    let play = s.play(Script::say(vec![0; 320]), Duration::ZERO);
    let mut listener = Listener::new(ListenConfig::default());
    let far: SocketAddr = "192.0.2.20:49172".parse().unwrap();
    for packet in run(&mut s, play, Duration::ZERO) {
        listener.on_datagram(packet.at, Flow::Rtp, far, &packet.bytes);
    }
    let heard: Heard = listener.heard();
    assert_eq!((heard.pcm.len(), heard.unknown_payload), (0, 2));
    assert_eq!(Codec::of_payload_number(18), None);
    assert_eq!(Codec::playing_payload_number(18), Some(Codec::G729Opaque));
}
