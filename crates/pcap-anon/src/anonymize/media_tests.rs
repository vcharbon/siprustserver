//! A call's media anonymised with its messages: each stream's addresses
//! mapped as the descriptions that state them are, its SSRC, its counts and
//! its instants kept, its instants after the group's `t0_us`, no pair
//! derived for a call with no element, and no payload hash in the
//! document.

use std::net::SocketAddr;

use sip_message::sdp_stream::first_audio_stream;
use sip_message::{sniff, ToolReading};
use sip_pcap::emit::flows_to_doc;
use sip_pcap::enrich::EnrichOptions;
use sip_pcap::flow::{build_flows, FlowConfig};
use sip_pcap::{Datagram, DecodeStats};

use super::*;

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

/// The leak check reads a stream's addresses: the anonymised document
/// leaks none, and one with a stream's raw address put back leaks it.
#[test]
fn a_streams_raw_address_left_in_the_document_is_a_leak() {
    let raw = captured();
    let mut out = captured();
    let scope = Scope::default();
    let report =
        anonymize_in(&mut out, &crate::testflow::plan(), &Seed::from_bytes([9; 32]), &scope)
            .unwrap();
    let reading = crate::testflow::reading();
    let leaks = |doc: &Flows| crate::verify::leaks::leaks(doc, &scope, &report.fakes, &reading);
    assert_eq!(leaks(&out).total(), 0, "{:?}", leaks(&out));
    let stream = |doc: &Flows| doc.groups[0].media.as_ref().unwrap().streams[0].clone();
    let mut left = out.clone();
    left.groups[0].media.as_mut().unwrap().streams[0].dst = stream(&raw).dst;
    assert_eq!(leaks(&left).addresses, 1, "bob's raw media address");
}
