//! A line a decision states on the INVITE [`build_b_leg`] mints that cannot
//! take its place there — a header set, a charging host or a part line the
//! wire cannot carry whole (ADR-0053), a part line that is no entity header of
//! a part lifted to be the body (RFC 2045 §9), a header the stack binds — is
//! left out and handed back; the INVITE leaves without it.

use call::features::ChargingVectorFeature;
use sip_ids::TurnIds;
use sip_message::generators::CapabilitySet;
use sip_message::parser::custom::CustomParser;
use sip_message::write_check::WriteRefusal;
use sip_message::{HeaderName, MultipartPart, SipMessage, SipParser, SipRequest};

use super::advert::advertisement_tests::a_leg_invite_carrying;
use crate::config::B2buaConfig;
use crate::effects::OutboundBody;
use crate::rules::relay::{build_b_leg, CallMarks};
use b2bua_sdk::model::Body;

const SPLITTING: &str = "ok\r\nVia: SIP/2.0/UDP 192.0.2.66:5060;branch=z9hG4bKinjected";

/// The INVITE minted with `header_updates`, `charging` and `body`, and what
/// was left out of it.
fn minted(
    header_updates: &[(String, Option<String>)],
    charging: Option<&ChargingVectorFeature>,
    body: Option<&Body>,
) -> (SipRequest, Vec<WriteRefusal>) {
    minted_from(&a_leg_invite_carrying(&[]), header_updates, charging, body)
}

/// [`minted`] for the originator's INVITE `a_leg_invite`.
fn minted_from(
    a_leg_invite: &SipRequest,
    header_updates: &[(String, Option<String>)],
    charging: Option<&ChargingVectorFeature>,
    body: Option<&Body>,
) -> (SipRequest, Vec<WriteRefusal>) {
    let mut skipped = Vec::new();
    let (_leg, effect) = build_b_leg(
        CallMarks {
            call_ref: "w0|call-ref|xyz",
            incarnation_mark: "k",
            is_emergency: false,
            owners: crate::owners::Owners::none(),
        },
        "b-1",
        a_leg_invite,
        ("192.0.2.7".to_string(), 5060),
        None,
        None,
        None,
        &B2buaConfig::default(),
        &mut TurnIds::fixed(0x643),
        body,
        header_updates,
        &CapabilitySet::default(),
        charging,
        &[],
        &[],
        None,
        true,
        0,
        &mut skipped,
    )
    .expect("no identity rewrites, so nothing to refuse");
    match effect.body {
        OutboundBody::Request(r) => (r, skipped),
        OutboundBody::Response(_) | OutboundBody::Datagram(_) => panic!("an INVITE"),
    }
}

fn lines(req: &SipRequest, name: &str) -> Vec<String> {
    req.raw(HeaderName::from(name)).map(str::to_string).collect()
}

#[test]
fn a_set_with_a_line_break_is_left_out_and_the_others_ride() {
    let updates = [
        ("X-Split".to_string(), Some(SPLITTING.to_string())),
        ("X/Bad".to_string(), Some("v".to_string())),
        ("X-Kept".to_string(), Some("fine".to_string())),
    ];
    let (invite, skipped) = minted(&updates, None, None);
    assert_eq!(skipped.len(), 2, "{skipped:?}");
    assert!(lines(&invite, "X-Split").is_empty());
    assert_eq!(lines(&invite, "X-Kept"), ["fine"]);
    assert_eq!(invite.via().len(), 1);
    assert!(!String::from_utf8_lossy(invite.image()).contains("z9hG4bKinjected"));
}

#[test]
fn a_charging_host_with_a_line_break_mints_no_vector() {
    let arm =
        ChargingVectorFeature { generated_at: Some(SPLITTING.to_string()), ..Default::default() };
    let (invite, skipped) = minted(&[], Some(&arm), None);
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(lines(&invite, "P-Charging-Vector").is_empty());
}

#[test]
fn a_part_line_with_a_line_break_is_left_out_of_the_body() {
    let parts = vec![
        MultipartPart::new("application/pidf+xml", b"<presence/>".to_vec())
            .with_header("Content-ID", "<loc@example.invalid>")
            .with_header("X-Note", SPLITTING),
        MultipartPart::new("application/vnd.example.data", vec![0x77, 0x15]),
    ];
    let body = Body::from_leg(Vec::new(), "a".to_string()).with_parts(parts);
    let (invite, skipped) = minted(&[], None, Some(&body));
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    let text = String::from_utf8_lossy(invite.body());
    assert!(text.contains("<loc@example.invalid>"), "{text}");
    assert!(!text.contains("z9hG4bKinjected"), "{text}");
}

/// A part that is the whole body brings only its `Content-` lines onto the
/// INVITE (RFC 2045 §9): a `Replaces` or `Authorization` in its head is left
/// out and handed back, never a request header.
#[test]
fn a_lifted_part_brings_no_request_header() {
    let parts = vec![MultipartPart::new("application/pidf+xml", b"<presence/>".to_vec())
        .with_header("Content-ID", "<loc@example.invalid>")
        .with_header("Replaces", "abc@192.0.2.1;to-tag=1;from-tag=2")
        .with_header("Authorization", "Digest username=\"u\"")];
    let body = Body::from_leg(Vec::new(), "a".to_string()).with_parts(parts);
    let (invite, skipped) = minted(&[], None, Some(&body));
    assert!(lines(&invite, "Replaces").is_empty());
    assert!(lines(&invite, "Authorization").is_empty());
    assert_eq!(lines(&invite, "Content-ID"), ["<loc@example.invalid>"]);
    assert_eq!(&invite.body()[..], b"<presence/>");
    assert_eq!(skipped.len(), 2, "{skipped:?}");
}

/// Whether one of `skipped` names the header `name`.
fn refuses(skipped: &[WriteRefusal], name: &str) -> bool {
    skipped.iter().any(|refusal| refusal.reason.contains(name))
}

/// A header the transaction, a negotiation, an authentication exchange, a
/// dialog reference or the body binds is the stack's to state on the INVITE
/// it mints (RFC 3261 §16.6, §20): a decision's set of one is left out and
/// handed back, so the minted body keeps its own `Content-Type`. The
/// originator's session interval rides whatever the decision states of it
/// (RFC 4028 §8.1: the stack runs no session timer), and so does a capability
/// set the mint narrows.
#[test]
fn a_bound_header_a_decision_sets_is_left_out_of_the_minted_invite() {
    for session_expires in [Some("90"), None] {
        let mut updates = [
            ("Require", "zz-ext"),
            ("Authorization", "Digest username=\"mallory\""),
            ("Replaces", "other@192.0.2.1;to-tag=t;from-tag=f"),
            ("Content-Type", "text/plain"),
            ("Allow", "INVITE, ACK, BYE"),
            ("X-Kept", "fine"),
        ]
        .map(|(name, value)| (name.to_string(), Some(value.to_string())))
        .to_vec();
        updates.push(("Session-Expires".to_string(), session_expires.map(str::to_string)));
        let a = a_leg_invite_carrying(&[("Session-Expires", "1800;refresher=uac")]);
        let sdp = b"v=0\r\no=- 1 1 IN IP4 192.0.2.5\r\ns=-\r\nt=0 0\r\n".to_vec();
        let body = Body::own(sdp.clone(), None);
        let (invite, skipped) = minted_from(&a, &updates, None, Some(&body));
        for name in ["Require", "Authorization", "Replaces"] {
            assert!(lines(&invite, name).is_empty(), "{name} rides: {:?}", invite.headers());
        }
        assert_eq!(lines(&invite, "Content-Type"), ["application/sdp"]);
        assert_eq!(&invite.body()[..], &sdp[..]);
        assert_eq!(
            lines(&invite, "Session-Expires"),
            ["1800;refresher=uac"],
            "the originator's under {session_expires:?}"
        );
        assert_eq!(lines(&invite, "Allow"), ["INVITE, ACK, BYE"]);
        assert_eq!(lines(&invite, "X-Kept"), ["fine"]);
        assert_eq!(skipped.len(), 5, "{skipped:?}");
        for name in ["Require", "Authorization", "Replaces", "Content-Type", "Session-Expires"] {
            assert!(refuses(&skipped, name), "{name} is handed back: {skipped:?}");
        }
    }
}

/// A decision's removal of a line describing the body the INVITE relays whole
/// is refused like a set (RFC 3261 §20.11): the line still describes the
/// body, the removal handed back.
#[test]
fn a_bound_header_a_decision_removes_still_describes_the_relayed_body() {
    let sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.5\r\ns=-\r\nt=0 0\r\n";
    let raw = format!(
        "INVITE sip:bob@10.244.2.7:5060 SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\n\
Via: SIP/2.0/UDP 192.0.2.5:5060;branch=z9hG4bK-alice;lg=a\r\n\
Max-Forwards: 70\r\n\
From: <sip:alice@192.0.2.5:5060>;tag=alice-from-tag\r\n\
To: <sip:bob@10.244.2.7:5060>\r\n\
Call-ID: alice-call-id@192.0.2.5\r\n\
CSeq: 314 INVITE\r\n\
Content-Type: application/sdp\r\n\
Content-Disposition: session;handling=required\r\n\
Content-Length: {}\r\n\r\n{sdp}",
        sdp.len()
    );
    let a = match CustomParser::new().parse(raw.as_bytes()).expect("the fixture INVITE parses") {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => panic!("a request"),
    };
    let updates = [("Content-Disposition".to_string(), None)];
    let (invite, skipped) = minted_from(&a, &updates, None, None);
    assert_eq!(lines(&invite, "Content-Disposition"), ["session;handling=required"]);
    assert_eq!(&invite.body()[..], sdp.as_bytes());
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(refuses(&skipped, "Content-Disposition"), "{skipped:?}");
}

/// The leg minted with `new_from` / `new_to` stated, and what was left out.
fn rewritten(
    new_from: &str,
    new_to: &str,
) -> Result<(SipRequest, Vec<WriteRefusal>), super::UnreadableAddress> {
    let a = a_leg_invite_carrying(&[]);
    dialled_under(&a, Some(new_from), Some(new_to), &B2buaConfig::default())
}

/// The leg minted from the originator's INVITE `a`, `new_from` / `new_to`
/// stated, under `config`, and what was left out.
fn dialled_under(
    a: &SipRequest,
    new_from: Option<&str>,
    new_to: Option<&str>,
    config: &B2buaConfig,
) -> Result<(SipRequest, Vec<WriteRefusal>), super::UnreadableAddress> {
    let mut skipped = Vec::new();
    let (_leg, effect) = build_b_leg(
        CallMarks {
            call_ref: "w0|call-ref|xyz",
            incarnation_mark: "k",
            is_emergency: false,
            owners: crate::owners::Owners::none(),
        },
        "b-1",
        a,
        ("192.0.2.7".to_string(), 5060),
        None,
        new_from,
        new_to,
        config,
        &mut TurnIds::fixed(0x643),
        None,
        &[],
        &CapabilitySet::default(),
        None,
        &[],
        &[],
        None,
        true,
        0,
        &mut skipped,
    )?;
    match effect.body {
        OutboundBody::Request(r) => Ok((r, skipped)),
        OutboundBody::Response(_) | OutboundBody::Datagram(_) => panic!("an INVITE"),
    }
}

/// The field and the text a refusal to dial names.
fn refusal_of(
    dialled: Result<(SipRequest, Vec<WriteRefusal>), super::UnreadableAddress>,
) -> Option<(&'static str, String)> {
    dialled.err().map(|refusal| (refusal.field, refusal.value))
}

/// An identity replace the wire cannot carry dials no leg, the refusal
/// naming the field alone, none of the stated text: the B2BUA never sends
/// the relayed identity in its place. One that does not read refuses the
/// leg too; the other replace alone dials it.
#[test]
fn an_identity_with_a_line_break_dials_no_leg() {
    let split = format!("\"x{SPLITTING}\" <sip:mallory@example.com>");
    let refused = refusal_of(rewritten(&split, "<sip:bob@example.com>"));
    assert_eq!(refused, Some(("new_from", String::new())));
    let refused = refusal_of(rewritten("<sip:alice@example.com>", &split));
    assert_eq!(refused, Some(("new_to", String::new())));
    assert!(rewritten("<sip:mallory@example.com", "<sip:bob@example.com>").is_err());
    let (invite, skipped) =
        rewritten("<sip:alice@example.com>", "<sip:bob@example.com>").expect("the leg is built");
    assert_eq!((invite.to().uri().user(), skipped.len()), (Some("bob"), 0));
}

/// The bytes of the line `name` of `invite`, its name and `: ` included.
fn line_bytes(invite: &SipRequest, name: &str) -> usize {
    let line = lines(invite, name).into_iter().next().unwrap_or_default();
    name.len() + ": ".len() + line.len()
}

/// [`B2buaConfig::default`] with the next hop's first-ingress line bound at
/// `bytes`.
fn line_bound(bytes: usize) -> B2buaConfig {
    let mut config = B2buaConfig::default();
    config.parser_limits.first_ingress.header_length = bytes;
    config
}

/// The originator's INVITE identified by the From line `from` and the To
/// line `to`.
fn a_leg_identified(from: &str, to: &str) -> SipRequest {
    let raw = format!(
        "INVITE sip:bob@192.0.2.7:5060 SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.5:5060;branch=z9hG4bK-alice;lg=a\r\n\
Max-Forwards: 70\r\n\
From: {from}\r\n\
To: {to}\r\n\
Contact: <sip:alice@192.0.2.5:5060>\r\n\
Call-ID: c@192.0.2.5\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\r\n"
    );
    match CustomParser::new().parse(raw.as_bytes()).expect("the fixture INVITE parses") {
        SipMessage::Request(r) => r,
        SipMessage::Response(_) => panic!("a request"),
    }
}

/// A stated From whose line, under the tag the B2BUA draws, passes the
/// first-ingress bound its next hop reads the new request under (RFC 3261
/// §8.1.1.3: the tag is the B2BUA's) dials no leg, the refusal naming the
/// field alone: the relayed identity, shorter, never stands in its place.
/// At the bound it is dialled. A stated To likewise.
#[test]
fn a_stated_identity_whose_line_passes_the_next_hops_bound_dials_no_leg() {
    let a = a_leg_invite_carrying(&[]);
    let from = "\"Example Caller\" <sip:5550100@192.0.2.9>";
    let to = format!("\"Example Callee {}\" <sip:5550199@192.0.2.9>", "x".repeat(64));
    let stated = |config: &B2buaConfig, from, to| {
        dialled_under(&a, from, to, config).expect("the leg is built")
    };
    let (at_default, _) = stated(&B2buaConfig::default(), Some(from), None);
    let from_line = line_bytes(&at_default, "From");
    assert!(from_line > line_bytes(&a, "From"), "the relayed From is shorter");
    let (invite, skipped) = stated(&line_bound(from_line), Some(from), None);
    assert_eq!((invite.from().display(), skipped.len()), (Some("Example Caller"), 0));
    let refused = refusal_of(dialled_under(&a, Some(from), None, &line_bound(from_line - 1)));
    assert_eq!(refused, Some(("new_from", String::new())));

    let (at_default, _) = stated(&B2buaConfig::default(), None, Some(&to));
    let to_line = line_bytes(&at_default, "To");
    let (invite, skipped) = stated(&line_bound(to_line), None, Some(&to));
    assert_eq!((invite.to().uri().user(), skipped.len()), (Some("5550199"), 0));
    let refused = refusal_of(dialled_under(&a, None, Some(&to), &line_bound(to_line - 1)));
    assert_eq!(refused, Some(("new_to", String::new())));
}

/// The originator's From relayed whose line, under the tag the B2BUA draws
/// in place of the originator's shorter one, passes the next hop's
/// first-ingress bound: no leg is dialled, the refusal naming the field
/// alone, none of the originator's text. At the bound it is dialled. The
/// To, which the B2BUA writes in angle brackets, likewise.
#[test]
fn a_relayed_identity_whose_line_passes_the_next_hops_bound_dials_no_leg() {
    let from = format!("sip:{}@192.0.2.5;tag=1", "a".repeat(64));
    let a = a_leg_identified(&from, "<sip:bob@192.0.2.7:5060>");
    let (at_default, _) = dialled_under(&a, None, None, &B2buaConfig::default()).expect("built");
    let from_line = line_bytes(&at_default, "From");
    assert!(from_line > "From: ".len() + from.len(), "the B2BUA's tag and brackets are longer");
    assert!(dialled_under(&a, None, None, &line_bound(from_line)).is_ok(), "at the bound");
    let refused = dialled_under(&a, None, None, &line_bound(from_line - 1)).err();
    let refused = refused.map(|refusal| (refusal.field, refusal.value));
    assert_eq!(refused, Some(("from", String::new())));

    let to = format!("sip:{}@192.0.2.7:5060", "b".repeat(64));
    let a = a_leg_identified("<sip:alice@192.0.2.5>;tag=alice-from-tag", &to);
    let (at_default, _) = dialled_under(&a, None, None, &B2buaConfig::default()).expect("built");
    let to_line = line_bytes(&at_default, "To");
    assert_eq!(to_line, "To: ".len() + to.len() + "<>".len());
    assert!(dialled_under(&a, None, None, &line_bound(to_line)).is_ok(), "at the bound");
    let refused = dialled_under(&a, None, None, &line_bound(to_line - 1)).err();
    let refused = refused.map(|refusal| (refusal.field, refusal.value));
    assert_eq!(refused, Some(("to", String::new())));
}

/// The lines of the head of `invite`, its start line included, up to the
/// blank line that ends it.
fn head_lines(invite: &SipRequest) -> usize {
    let image = String::from_utf8_lossy(invite.image()).into_owned();
    image.split("\r\n\r\n").next().map_or(0, |head| head.split("\r\n").count())
}

/// [`B2buaConfig::default`] with the next hop's first-ingress bound on the
/// lines of a head at `lines`.
fn head_bound(lines: usize) -> B2buaConfig {
    let mut config = B2buaConfig::default();
    config.parser_limits.first_ingress.header_lines = lines;
    config
}

/// The originator's INVITE carrying lines of its own, which ride, and a
/// decision setting three more: the leg whose head, as the B2BUA builds
/// it, passes the bound on the lines of a head its next hop reads the new
/// request under (RFC 3261 §7.3, ADR-0001) dials no leg, the refusal naming
/// the INVITE alone and none of its text. At the bound it is dialled.
#[test]
fn a_leg_whose_head_passes_the_next_hops_line_bound_dials_no_leg() {
    let own: Vec<(String, String)> =
        (0..20).map(|n| (format!("X-Own-{n}"), n.to_string())).collect();
    let own: Vec<(&str, &str)> = own.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    let a = a_leg_invite_carrying(&own);
    let sets: Vec<(String, Option<String>)> =
        (0..3).map(|n| (format!("X-Set-{n}"), Some(n.to_string()))).collect();
    let dialled = |config: &B2buaConfig| {
        let mut skipped = Vec::new();
        build_b_leg(
            CallMarks {
                call_ref: "w0|call-ref|xyz",
                incarnation_mark: "k",
                is_emergency: false,
                owners: crate::owners::Owners::none(),
            },
            "b-1",
            &a,
            ("192.0.2.7".to_string(), 5060),
            None,
            None,
            None,
            config,
            &mut TurnIds::fixed(0x643),
            None,
            &sets,
            &CapabilitySet::default(),
            None,
            &[],
            &[],
            None,
            true,
            0,
            &mut skipped,
        )
        .map(|(_leg, effect)| match effect.body {
            OutboundBody::Request(r) => r,
            OutboundBody::Response(_) | OutboundBody::Datagram(_) => panic!("an INVITE"),
        })
    };
    let at_default = dialled(&B2buaConfig::default()).expect("the leg is built");
    let head = head_lines(&at_default);
    assert!(head > own.len() + sets.len(), "the B2BUA's own lines are counted: {head}");
    let at_bound = dialled(&head_bound(head)).expect("at the bound");
    assert_eq!(lines(&at_bound, "X-Set-2"), ["2"]);
    let refused =
        dialled(&head_bound(head - 1)).err().map(|refusal| (refusal.field, refusal.value));
    assert_eq!(refused, Some(("invite", String::new())));
}
