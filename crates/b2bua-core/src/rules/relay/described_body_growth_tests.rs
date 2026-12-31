//! What describing a sent body costs: in proportion to the lines describing
//! it and the lines of the message beside them, never to their product.

use sip_ids::TurnIds;
use sip_message::generators::CapabilitySet;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipHeader, SipMessage, SipParser, SipRequest, SipStr};

use crate::config::B2buaConfig;
use crate::owners::Owners;
use crate::rules::relay::{build_b_leg, describe_body, CallMarks};
use b2bua_sdk::body::{Body, BodyAuthor};

/// `n` extension header lines, no two of one name.
fn lines(prefix: &str, n: usize) -> Vec<SipHeader> {
    (0..n)
        .map(|k| SipHeader {
            name: SipStr::owned(&format!("{prefix}-Extension-{k:04}")),
            value: SipStr::owned("1"),
        })
        .collect()
}

/// Asserts that `op` four times larger retires at most five times what it
/// does: linear, with a quarter of slack.
fn assert_linear(op: impl Fn(usize) -> Box<dyn Fn()>) {
    let cost = |n| insn_counter::least_of_three(op(n)).expect("a user-space instruction counter");
    let (few, many) = (cost(25), cost(100));
    assert!(many <= 5 * few, "{few} instructions at 25, {many} at 100");
}

#[test]
fn the_lines_describing_a_body_join_the_others_in_linear_time() {
    assert_linear(|n| {
        let (own, descriptors) = (lines("X", 4 * n), lines("Content", 4 * n));
        Box::new(move || {
            let mut headers = own.clone();
            describe_body(&mut headers, b"sent", &descriptors);
            assert_eq!(headers.len(), 8 * n, "no two of one name");
        })
    });
}

/// An originator's INVITE of `n` extension header lines.
fn invite_of(n: usize) -> SipRequest {
    let own: String =
        lines("X", n).iter().map(|h| format!("{}: {}\r\n", h.name, h.value)).collect();
    let raw = format!(
        "INVITE sip:bob@192.0.2.7:5060 SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.5:5060;branch=z9hG4bK-alice\r\n\
Max-Forwards: 70\r\n\
From: <sip:alice@192.0.2.5>;tag=a\r\n\
To: <sip:bob@192.0.2.7>\r\n\
Contact: <sip:alice@192.0.2.5>\r\n\
Call-ID: growth@192.0.2.5\r\n\
CSeq: 1 INVITE\r\n\
{own}Content-Length: 0\r\n\r\n"
    );
    match CustomParser::new().parse(raw.as_bytes()) {
        Ok(SipMessage::Request(req)) => req,
        other => panic!("an INVITE of {n} extension lines: {other:?}"),
    }
}

/// A configuration under which no number of header lines refuses a dialled
/// INVITE.
fn unbounded_lines() -> B2buaConfig {
    let mut config = B2buaConfig::default();
    config.parser_limits.first_ingress.header_lines = usize::MAX;
    config
}

#[test]
fn a_dialled_invite_of_a_described_body_is_built_in_linear_time() {
    assert_linear(|n| {
        let (config, invite) = (unbounded_lines(), invite_of(n));
        let body = Body {
            bytes: b"sent".to_vec(),
            content_type: Some("text/plain".into()),
            author: BodyAuthor::Stack,
            parts: None,
            descriptors: lines("Content", 16 * n),
        };
        Box::new(move || {
            let built = build_b_leg(
                CallMarks {
                    call_ref: "w0|call-ref|xyz",
                    incarnation_mark: "k",
                    is_emergency: false,
                    owners: Owners::none(),
                },
                "b-2",
                &invite,
                ("192.0.2.7".to_string(), 5060),
                None,
                None,
                None,
                &config,
                &mut TurnIds::fixed(1),
                Some(&body),
                &[],
                &CapabilitySet::default(),
                None,
                &[],
                &[],
                None,
                false,
                0,
                &mut Vec::new(),
            );
            assert!(built.is_ok(), "the leg is built: {:?}", built.err());
        })
    });
}
