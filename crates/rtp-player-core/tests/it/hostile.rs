//! Hostile datagrams on either flow: the listener reads each, raw bytes or
//! a packet a stream sent with a few bytes replaced, counts it on its flow,
//! and keeps no more state than its bounds.

use std::net::SocketAddr;
use std::time::Duration;

use proptest::collection::vec;
use proptest::prelude::*;
use rtp_player_core::{
    Flow, Limits, ListenConfig, Listener, ReportConfig, RtcpStep, Script, Stream, StreamConfig,
    ToneEvent, Verb,
};

use crate::wire::{ms, run};

/// What a reporting stream sends: audio, an event, and an SR with a CNAME.
fn sent() -> Vec<Vec<u8>> {
    let reports =
        Some(ReportConfig { interval: ms(100), cname: "carol@192.0.2.30".into(), limit: None });
    let config = StreamConfig { reports, ..StreamConfig::default() };
    let mut s = Stream::new(config, 9, Duration::ZERO).unwrap();
    let script =
        Script::say(vec![500; 320]).then(Verb::Event(ToneEvent::new(3, ms(40), 5).unwrap()));
    let play = s.play(script, Duration::ZERO);
    let mut datagrams: Vec<Vec<u8>> =
        run(&mut s, play, Duration::ZERO).into_iter().map(|p| p.bytes).collect();
    let RtcpStep::Send(report) = s.next_rtcp(ms(100), &[]) else { panic!("a report is due") };
    datagrams.push(report);
    datagrams
}

fn far(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 66], port))
}

proptest! {
    #[test]
    fn every_datagram_is_counted_on_its_flow_within_the_bounds(
        raw in vec((vec(any::<u8>(), 0..300), any::<bool>(), any::<u16>()), 0..40),
        replaced in vec((any::<usize>(), any::<usize>(), any::<u8>()), 0..12),
    ) {
        let limits =
            Limits { sources: 4, addresses: 3, pcm_samples: 1000, events: 2, tape_packets: 3 };
        let mut listener =
            Listener::new(ListenConfig { limits, tape: true, ..ListenConfig::default() });
        let mut near = sent();
        for (which, at, value) in &replaced {
            let n = near.len();
            let d = &mut near[which % n];
            if !d.is_empty() {
                let i = at % d.len();
                d[i] = *value;
            }
        }
        let mut counts = (0u64, 0u64);
        let near = near.into_iter().map(|d| (d, false, 1));
        for (n, (datagram, on_rtcp, port)) in raw.into_iter().chain(near).enumerate() {
            let flow = if on_rtcp { Flow::Rtcp } else { Flow::Rtp };
            if on_rtcp { counts.1 += 1 } else { counts.0 += 1 }
            listener.on_datagram(ms(n as u64), flow, far(port), &datagram);
            let _ = listener.report_blocks(ms(n as u64));
        }
        let heard = listener.heard();
        prop_assert_eq!((heard.packets, heard.rtcp.packets), counts);
        prop_assert!(heard.streams.len() <= 4);
        prop_assert!(heard.sources.len() <= 3 && heard.rtcp.sources.len() <= 3);
        prop_assert!(heard.pcm.len() <= 1000);
        prop_assert!(heard.events.len() <= 2);
        let taped: usize = heard.tape.packets.iter().map(|p| p.samples.len()).sum();
        prop_assert!(heard.tape.packets.len() <= 3);
        prop_assert!(taped <= 1000 && taped == heard.tape.samples);
    }
}
