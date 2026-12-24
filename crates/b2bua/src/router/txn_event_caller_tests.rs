//! What the record of a call keeps of who opened it.

use std::net::SocketAddr;

use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;
use sip_net::stream::{Ends, PeerCertificate, PeerName};

use super::*;

fn identity(certificate: Option<PeerCertificate>) -> PeerIdentity {
    let at = |host: u8, port| SocketAddr::from(([192, 0, 2, host], port));
    PeerIdentity {
        name: PeerName::new("carrier").unwrap(),
        certificate,
        ends: Ends { local: at(10, 5061), peer: at(1, 49152) },
        version: TlsVersion::V1_2,
    }
}

fn request(method: &str, tag: &str) -> SipMessage {
    let raw = format!(
        "{method} sip:bob@192.0.2.10 SIP/2.0\r\nVia: SIP/2.0/TLS 192.0.2.1;branch=z9hG4bK-c\r\n\
         Max-Forwards: 70\r\nFrom: <sip:alice@192.0.2.1>;tag=a\r\nTo: <sip:bob@192.0.2.10>{tag}\r\n\
         Call-ID: c\r\nCSeq: 1 {method}\r\nContact: <sip:alice@192.0.2.1>\r\n\
         Content-Length: 0\r\n\r\n"
    );
    CustomParser::new().parse(raw.as_bytes()).expect("parses")
}

#[test]
fn a_call_is_opened_with_what_the_connection_proved_of_its_caller() {
    let shown = PeerCertificate {
        authorities: vec!["customers".into()],
        names: vec!["sip.carrier.example.com".into()],
        issuer: vec![0x30, 0],
        serial: vec![7],
        fingerprint: [9; 32],
    };
    let peer = identity(Some(shown));
    let caller = caller_of(&request("INVITE", ""), Some(&peer)).expect("it opens a call");
    assert_eq!((caller.name.as_str(), caller.tls.as_str()), ("carrier", "1.2"));
    assert_eq!((caller.from, caller.reached), (peer.ends.peer, peer.ends.local));
    let facts = caller.certificate.expect("it showed one");
    assert_eq!(facts.authorities, ["customers"]);
    assert_eq!((facts.names, facts.are_all_names), (vec!["sip.carrier.example.com".into()], true));
    assert_eq!((facts.issuer, facts.serial), (Some(vec![0x30, 0]), Some(vec![7])));
    assert_eq!(facts.fingerprint, [9; 32]);
}

#[test]
fn a_message_that_opens_no_call_carries_no_caller() {
    let peer = identity(None);
    assert!(caller_of(&request("INVITE", ""), Some(&peer)).is_some());
    assert!(caller_of(&request("INVITE", ";tag=b"), Some(&peer)).is_none(), "in a dialog");
    assert!(caller_of(&request("OPTIONS", ""), Some(&peer)).is_none());
    assert!(caller_of(&request("INVITE", ""), None).is_none(), "nobody is authenticated");
}
