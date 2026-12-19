//! A call's media anonymised with its messages: each stream's addresses
//! mapped as the descriptions that state them are, its SSRC, its counts and
//! its instants kept, its instants after the group's `t0_us`, no pair
//! derived for a call with no element, no payload hash in the document,
//! the groups and streams in the raw order; and the leak check over every
//! address the document names outside its messages.

use std::net::SocketAddr;

use sip_message::sdp_stream::first_audio_stream;
use sip_message::{sniff, ToolReading};
use sip_pcap::emit::flows_to_doc;
use sip_pcap::enrich::EnrichOptions;
use sip_pcap::flow::{build_flows, FlowConfig};
use sip_pcap::{Datagram, DecodeStats};

use super::*;
use crate::model::{self, Evidence};

/// RFC 9637 addresses, which the default scope maps as it maps a global
/// address.
const ALICE: &str = "[3fff::10]";
const BOB: &str = "[3fff::20]";

fn sdp(host: &str, port: u16) -> String {
    let ip = host.trim_matches(['[', ']']);
    format!(
        "v=0\r\no=- 1 1 IN IP6 {ip}\r\ns=-\r\nc=IN IP6 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"
    )
}

fn sip(start: &str, cseq: &str, to_tag: bool, body: Option<String>) -> Vec<u8> {
    let to = if to_tag { "<sip:bob@example.com>;tag=b1" } else { "<sip:bob@example.com>" };
    let body = body.unwrap_or_default();
    let typed = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    format!(
        "{start}\r\nVia: SIP/2.0/UDP {ALICE}:5060;branch=z9hG4bK{}\r\n\
         From: <sip:alice@example.com>;tag=a1\r\nTo: {to}\r\nCall-ID: media-1\r\n\
         CSeq: {cseq}\r\nMax-Forwards: 70\r\nContact: <sip:{ALICE}:5060>\r\n\
         {typed}Content-Length: {}\r\n\r\n{body}",
        cseq.len(),
        body.len()
    )
    .into_bytes()
}

fn rtp(seq: u16) -> Vec<u8> {
    let mut packet = vec![0x80, 8];
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
    packet.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    packet.extend_from_slice(&[0xd5; 160]);
    packet
}

fn at(host: &str, port: u16) -> SocketAddr {
    format!("{host}:{port}").parse().unwrap()
}

/// A call from alice to bob whose answer states bob's media, alice's
/// media to it, and the BYE.
fn captured() -> Flows {
    let (alice, bob) = (at(ALICE, 5060), at(BOB, 5060));
    let invite = "INVITE sip:bob@example.com SIP/2.0";
    let mut datagrams = vec![
        (alice, bob, sip(invite, "1 INVITE", false, Some(sdp(ALICE, 49170)))),
        (bob, alice, sip("SIP/2.0 200 OK", "1 INVITE", true, Some(sdp(BOB, 5004)))),
        (alice, bob, sip("ACK sip:bob@example.com SIP/2.0", "1 ACK", true, None)),
    ];
    datagrams.extend((0..20).map(|seq| (at(ALICE, 49170), at(BOB, 5004), rtp(seq))));
    datagrams.push((alice, bob, sip("BYE sip:bob@example.com SIP/2.0", "2 BYE", true, None)));
    datagrams.push((bob, alice, sip("SIP/2.0 200 OK", "2 BYE", true, None)));
    let datagrams: Vec<Datagram> = datagrams
        .into_iter()
        .enumerate()
        .map(|(i, (src, dst, payload))| Datagram {
            ts_us: 1_000_000 + 20_000 * u64::try_from(i).unwrap(),
            src,
            dst,
            payload,
            probe: 0,
        })
        .collect();
    let flows = build_flows(&datagrams, &FlowConfig::standard(ToolReading::plain_rfc()));
    let options = EnrichOptions::under(ToolReading::plain_rfc());
    flows_to_doc(&flows, &DecodeStats::default(), &options).unwrap()
}

/// `count` calls from alice to bob, the `n`th on Call-ID `media-call-n`
/// and its own ports, each with media both ways.
fn calls(count: u16) -> Flows {
    let (alice, bob) = (at(ALICE, 5060), at(BOB, 5060));
    let invite = "INVITE sip:bob@example.com SIP/2.0";
    let mut datagrams = Vec::new();
    for n in 0..count {
        let of_call = |bytes: Vec<u8>| {
            let text = String::from_utf8(bytes).unwrap();
            text.replace("Call-ID: media-1", &format!("Call-ID: media-call-{n}")).into_bytes()
        };
        let (alice_rtp, bob_rtp) = (49170 + 2 * n, 5004 + 2 * n);
        let start = 1_000_000 + 1_000_000 * u64::from(n);
        let mut call = vec![
            (alice, bob, of_call(sip(invite, "1 INVITE", false, Some(sdp(ALICE, alice_rtp))))),
            (bob, alice, of_call(sip("SIP/2.0 200 OK", "1 INVITE", true, Some(sdp(BOB, bob_rtp))))),
        ];
        for seq in 0..10u16 {
            call.push((at(ALICE, alice_rtp), at(BOB, bob_rtp), rtp_of(0x0a00 + u32::from(n), seq)));
            call.push((at(BOB, bob_rtp), at(ALICE, alice_rtp), rtp_of(0x0b00 + u32::from(n), seq)));
        }
        datagrams.extend(call.into_iter().enumerate().map(|(i, (src, dst, payload))| Datagram {
            ts_us: start + 10_000 * u64::try_from(i).unwrap(),
            src,
            dst,
            payload,
            probe: 0,
        }));
    }
    let flows = build_flows(&datagrams, &FlowConfig::standard(ToolReading::plain_rfc()));
    let options = EnrichOptions::under(ToolReading::plain_rfc());
    flows_to_doc(&flows, &DecodeStats::default(), &options).unwrap()
}

fn rtp_of(ssrc: u32, seq: u16) -> Vec<u8> {
    let mut packet = rtp(seq);
    packet[8..12].copy_from_slice(&ssrc.to_be_bytes());
    packet
}

/// A group as its order shows: its legs, and each stream's SSRC, first
/// instant and packets.
type GroupOrder = (Vec<usize>, Vec<(u32, i64, u64)>);

/// The anonymised document keeps the raw one's groups, and each group's
/// streams, in their order: a case's `observed` names a stream by its
/// group's index and its own.
#[test]
fn the_anonymised_document_keeps_the_raw_order_of_groups_and_streams() {
    let raw = calls(3);
    let mut out = calls(3);
    anonymize_in(&mut out, &crate::testflow::plan(), &Seed::from_bytes([9; 32]), &Scope::default())
        .unwrap();
    let order = |doc: &Flows| -> Vec<GroupOrder> {
        let streams = |g: &model::Group| {
            let media = g.media.as_ref().expect("each call's media");
            media.streams.iter().map(|s| (s.ssrc, s.first_us, s.packets)).collect()
        };
        doc.groups.iter().map(|g| (g.legs.clone(), streams(g))).collect()
    };
    let raw_order = order(&raw);
    assert_eq!(raw_order.len(), 3);
    assert!(raw_order.iter().all(|(_, streams)| streams.len() == 2), "{raw_order:?}");
    assert_eq!(order(&out), raw_order);
}

/// The RTP address the description of the message at `msg` of `doc`'s
/// first leg states.
fn stated(doc: &Flows, msg: usize) -> SocketAddr {
    let raw = crate::model::wire(&doc.legs[0].msgs[msg]);
    first_audio_stream(sniff::body(&raw).unwrap()).unwrap().rtp.unwrap()
}

#[test]
fn a_streams_addresses_are_mapped_as_its_descriptions_and_its_figures_kept() {
    let original = captured();
    let mut out = captured();
    anonymize_in(&mut out, &crate::testflow::plan(), &Seed::from_bytes([9; 32]), &Scope::default())
        .unwrap();
    let before = original.groups[0].media.as_ref().expect("the call's media");
    let after = out.groups[0].media.as_ref().expect("kept by the anonymiser");
    let ([stream], [kept]) = (&before.streams[..], &after.streams[..]) else {
        panic!("one stream: {after:?}")
    };
    assert_eq!(kept.src, stated(&out, 0).to_string(), "alice's address as her offer states it");
    assert_eq!(kept.dst, stated(&out, 1).to_string(), "bob's address as his answer states it");
    assert_ne!(kept.src, stream.src, "the address is mapped");
    let figures = |s: &sip_pcap::doc::StreamJson| {
        let mut s = s.clone();
        (s.src, s.dst) = (String::new(), String::new());
        s
    };
    assert_eq!(figures(kept), figures(stream), "SSRC, counts and instants kept");
    assert_eq!(kept.ssrc, 0x1234_5678);
    let first_rtp_us = 1_060_000;
    let t0_us = original.groups[0].t0_us;
    assert_eq!(t0_us + u64::try_from(stream.first_us).unwrap(), first_rtp_us);
    assert_eq!(kept.screening.pass_through, sip_pcap::doc::PassThroughJson::NoPair);
    let text = serde_json::to_string(&out).unwrap();
    assert!(!text.contains("hash"), "no payload hash in the document");
}

/// The raw document, the anonymised one, and the leak check of the run
/// that anonymised it.
fn anonymised() -> (Flows, Flows, impl Fn(&Flows) -> crate::verify::leaks::Leaks) {
    let raw = captured();
    let mut out = captured();
    let scope = Scope::default();
    let report =
        anonymize_in(&mut out, &crate::testflow::plan(), &Seed::from_bytes([9; 32]), &scope)
            .unwrap();
    let reading = crate::testflow::reading();
    let leaks =
        move |doc: &Flows| crate::verify::leaks::leaks(doc, &scope, &report.fakes, &reading);
    (raw, out, leaks)
}

/// The leak check reads a stream's addresses: the anonymised document
/// leaks none, and one with either raw address of a stream put back leaks
/// it.
#[test]
fn a_streams_raw_address_left_in_the_document_is_a_leak() {
    let (raw, out, leaks) = anonymised();
    assert_eq!(leaks(&out).total(), 0, "{:?}", leaks(&out));
    let stream = |doc: &Flows| doc.groups[0].media.as_ref().unwrap().streams[0].clone();
    let mut source = out.clone();
    source.groups[0].media.as_mut().unwrap().streams[0].src = stream(&raw).src;
    assert_eq!(leaks(&source).addresses, 1, "alice's raw media address");
    let mut destination = out.clone();
    destination.groups[0].media.as_mut().unwrap().streams[0].dst = stream(&raw).dst;
    assert_eq!(leaks(&destination).addresses, 1, "bob's raw media address");
}

/// The leak check reads the addresses the document names outside its
/// messages: a hop's raw end, or a raw socket of a group's correlation
/// evidence, put back is a leak.
#[test]
fn a_hops_end_or_a_correlations_raw_socket_left_in_the_document_is_a_leak() {
    let (raw, out, leaks) = anonymised();
    let mut hop = out.clone();
    hop.legs[0].hops[0].b = raw.legs[0].hops[0].b.clone();
    assert_eq!(leaks(&hop).addresses, 1, "a raw end of the call's hop");
    let raw_socket = raw.legs[0].msgs[0].src.clone();
    let fake_socket = out.legs[0].msgs[0].dst.clone();
    let raw_host = raw_socket.parse::<SocketAddr>().unwrap().ip().to_string();
    let derived = |as_socket: &str, peer_socket: &str| Evidence::DerivedCallId {
        strategy: 0,
        legs: vec![0],
        prefix: "1-".to_string(),
        as_socket: as_socket.to_string(),
        peer_socket: peer_socket.to_string(),
        shared_hop: false,
        dt_us: 0,
    };
    for evidence in [
        derived(&raw_socket, &fake_socket),
        derived(&fake_socket, &raw_socket),
        Evidence::IdentityAdjacency { strategy: 0, legs: vec![0], shared_host: raw_host, dt_us: 0 },
    ] {
        let mut correlated = out.clone();
        correlated.groups[0].evidence.push(evidence.clone());
        assert_eq!(leaks(&correlated).addresses, 1, "{evidence:?}");
    }
}
