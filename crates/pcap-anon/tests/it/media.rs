//! The binary over a capture with media: two calls, each with a stream
//! each way, written as a pcap and extracted as `sipflow --json` extracts
//! it. `anonymize --verify` maps every stream's addresses and verifies;
//! `--check-reproducible` holds on the raw document, its first leg alone
//! included.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use sip_pcap::Datagram;

use crate::support::{arg, dir, extract, plan_args, run, said};

/// RFC 9637 addresses, which the default scope maps.
const PARTIES: [(&str, &str, &str); 2] =
    [("media-a", "[3fff::10]", "[3fff::20]"), ("media-b", "[3fff::30]", "[3fff::40]")];

fn at(host: &str, port: u16) -> SocketAddr {
    format!("{host}:{port}").parse().unwrap()
}

fn sdp(host: &str, port: u16) -> String {
    let ip = host.trim_matches(['[', ']']);
    format!(
        "v=0\r\no=- 1 1 IN IP6 {ip}\r\ns=-\r\nc=IN IP6 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"
    )
}

fn sip(call_id: &str, caller: &str, start: &str, cseq: &str, to_tag: bool, body: &str) -> Vec<u8> {
    let to = if to_tag { "<sip:bob@example.com>;tag=b1" } else { "<sip:bob@example.com>" };
    let typed = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    format!(
        "{start}\r\nVia: SIP/2.0/UDP {caller}:5060;branch=z9hG4bK{call_id}{}\r\n\
         From: <sip:alice@example.com>;tag=a1\r\nTo: {to}\r\nCall-ID: {call_id}\r\n\
         CSeq: {cseq}\r\nMax-Forwards: 70\r\nContact: <sip:{caller}:5060>\r\n\
         {typed}Content-Length: {}\r\n\r\n{body}",
        cseq.len(),
        body.len()
    )
    .into_bytes()
}

fn rtp(ssrc: u32, seq: u16) -> Vec<u8> {
    let mut packet = vec![0x80, 8];
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0xd5; 160]);
    packet
}

/// One call per entry of [`PARTIES`], one after the other: the INVITE and
/// its 200 stating each party's media, the ACK, ten packets each way, the
/// BYE and its 200.
fn datagrams() -> Vec<Datagram> {
    let mut out = Vec::new();
    for (n, (call_id, caller, callee)) in PARTIES.into_iter().enumerate() {
        let (a, b) = (at(caller, 5060), at(callee, 5060));
        let invite = format!("INVITE sip:bob@{callee} SIP/2.0");
        let mut call = vec![
            (a, b, sip(call_id, caller, &invite, "1 INVITE", false, &sdp(caller, 49170))),
            (b, a, sip(call_id, caller, "SIP/2.0 200 OK", "1 INVITE", true, &sdp(callee, 5004))),
            (
                a,
                b,
                sip(call_id, caller, &format!("ACK sip:bob@{callee} SIP/2.0"), "1 ACK", true, ""),
            ),
        ];
        for seq in 0..10u16 {
            call.push((at(caller, 49170), at(callee, 5004), rtp(0x0a00, seq)));
            call.push((at(callee, 5004), at(caller, 49170), rtp(0x0b00, seq)));
        }
        let bye = format!("BYE sip:bob@{callee} SIP/2.0");
        call.push((a, b, sip(call_id, caller, &bye, "2 BYE", true, "")));
        call.push((b, a, sip(call_id, caller, "SIP/2.0 200 OK", "2 BYE", true, "")));
        let start_us = 1_000_000 + 10_000_000 * u64::try_from(n).unwrap();
        out.extend(call.into_iter().enumerate().map(|(i, (src, dst, payload))| Datagram {
            ts_us: start_us + 20_000 * u64::try_from(i).unwrap(),
            src,
            dst,
            payload,
            probe: 0,
        }));
    }
    out
}

/// The two calls' raw document under `root`.
fn with_media(root: &Path) -> PathBuf {
    let pcap = root.join("media.pcap");
    std::fs::write(&pcap, sip_pcap::pcapout::datagrams_to_pcap(&datagrams()).unwrap()).unwrap();
    extract(&pcap, root)
}

/// The text of every stream's `src` and `dst` in the document at `path`.
fn stream_addresses(path: &Path) -> Vec<String> {
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let groups = doc["groups"].as_array().unwrap();
    let streams =
        groups.iter().flat_map(|g| g["media"]["streams"].as_array().cloned().unwrap_or_default());
    streams
        .flat_map(|s| {
            [s["src"].as_str().unwrap().to_string(), s["dst"].as_str().unwrap().to_string()]
        })
        .collect()
}

#[test]
fn anonymize_maps_every_streams_addresses_and_verifies() {
    let root = dir("media-anonymize");
    let flows = with_media(&root);
    let raw = stream_addresses(&flows);
    assert_eq!(raw.len(), 8, "two streams per call: {raw:?}");
    let out = root.join("media.anon.flows.json");
    let mut args = vec!["anonymize".to_string(), arg(&flows), arg(&out)];
    args.extend(["--seed-file".to_string(), arg(&root.join("media.seed")), "--fresh-seed".into()]);
    args.push("--verify".into());
    args.extend(plan_args());
    let ran = run(&args);
    assert!(ran.status.success(), "{}", said(&ran));
    let mapped = stream_addresses(&out);
    assert_eq!(mapped.len(), raw.len(), "every stream kept");
    let text = std::fs::read_to_string(&out).unwrap();
    for (party, address) in raw.iter().zip(&mapped) {
        assert_ne!(party, address, "{party} is mapped");
        let host = party.trim_start_matches('[').split(']').next().unwrap();
        assert!(!text.contains(host), "{host} is nowhere in the output");
    }
}

#[test]
fn check_reproducible_holds_on_a_document_with_media_and_on_its_first_leg() {
    let root = dir("media-check");
    let flows = with_media(&root);
    for sample in [None, Some("1")] {
        let mut args = vec!["anonymize".to_string(), arg(&flows), "--check-reproducible".into()];
        if let Some(n) = sample {
            args.extend(["--sample".to_string(), n.to_string()]);
        }
        args.extend(plan_args());
        let out = run(&args);
        assert!(out.status.success(), "{sample:?}: {}", said(&out));
        assert!(said(&out).contains("differ in 0 datagrams; 0 survivors"), "{}", said(&out));
        assert!(said(&out).contains("0 tokens no fake explains"), "{sample:?}: {}", said(&out));
    }
}
