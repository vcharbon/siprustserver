//! URI equivalence is RFC 3261 §19.1.4: the sets below are the RFC's own
//! examples. `==` stays the comparison of the parts as read.

use sip_message::header::Uri;
use sip_message::{CustomParser, SipParser, SipStr};

fn uri(text: &str) -> Uri {
    Uri::parse(&SipStr::owned(text)).unwrap_or_else(|e| panic!("{text}: {}", e.reason))
}

fn equivalent(a: &str, b: &str) -> bool {
    let (a, b) = (uri(a), uri(b));
    let forward = a.equivalent(&b);
    assert_eq!(forward, b.equivalent(&a), "symmetric");
    forward
}

#[test]
fn the_rfc_equivalent_sets() {
    for (a, b) in [
        ("sip:%61lice@atlanta.com;transport=TCP", "sip:alice@AtLanTa.CoM;Transport=tcp"),
        ("sip:carol@chicago.com", "sip:carol@chicago.com;newparam=5"),
        ("sip:carol@chicago.com", "sip:carol@chicago.com;security=on"),
        ("sip:carol@chicago.com;newparam=5", "sip:carol@chicago.com;security=on"),
        (
            "sip:biloxi.com;transport=tcp;method=REGISTER?to=sip:bob%40biloxi.com",
            "sip:biloxi.com;method=REGISTER;transport=tcp?to=sip:bob%40biloxi.com",
        ),
        (
            "sip:alice@atlanta.com?subject=project%20x&priority=urgent",
            "sip:alice@atlanta.com?priority=urgent&subject=project%20x",
        ),
    ] {
        assert!(equivalent(a, b), "{a} ~ {b}");
    }
}

#[test]
fn the_rfc_non_equivalent_sets() {
    for (a, b) in [
        ("SIP:ALICE@AtLanTa.CoM;Transport=udp", "sip:alice@AtLanTa.CoM;Transport=UDP"),
        ("sip:bob@biloxi.com", "sip:bob@biloxi.com:5060"),
        ("sip:bob@biloxi.com", "sip:bob@biloxi.com;transport=udp"),
        ("sip:bob@biloxi.com", "sip:bob@biloxi.com:6000;transport=tcp"),
        ("sip:carol@chicago.com", "sip:carol@chicago.com?Subject=next%20meeting"),
        ("sip:bob@phone21.boxesbybob.com", "sip:bob@192.0.2.4"),
        ("sip:carol@chicago.com;security=on", "sip:carol@chicago.com;security=off"),
    ] {
        assert!(!equivalent(a, b), "{a} !~ {b}");
    }
}

#[test]
fn the_other_rules_of_the_section() {
    // A SIP and a SIPS URI never match.
    assert!(!equivalent("sip:alice@atlanta.com", "sips:alice@atlanta.com"));
    // user, ttl, method and maddr present on one side only differ.
    for param in ["user=phone", "ttl=1", "method=INVITE", "maddr=192.0.2.1"] {
        let b = format!("sip:alice@atlanta.com;{param}");
        assert!(!equivalent("sip:alice@atlanta.com", &b), "{param}");
    }
    // A password, present on one side only, differs.
    assert!(!equivalent("sip:alice@atlanta.com", "sip:alice:secret@atlanta.com"));
    // A reserved character differs from its escape.
    assert!(!equivalent("sip:a%3Bb@atlanta.com", "sip:a;b@atlanta.com"));
    // An escaped `%` is no escape of what follows.
    assert!(!equivalent("sip:a%2541@atlanta.com", "sip:aA@atlanta.com"));
}

/// An IP-literal host compares as the address it names.
#[test]
fn an_ip_literal_host_is_its_address() {
    assert!(equivalent("sip:a@[::1]", "sip:a@[0:0::1]"));
    assert!(equivalent("sip:a@[2001:DB8::1]:5070", "sip:a@[2001:db8:0::1]:5070"));
    assert!(!equivalent("sip:a@[::1]", "sip:a@[::2]"));
    assert!(!equivalent("sip:a@[::ffff:192.0.2.1]", "sip:a@192.0.2.1"));
}

/// A parameter written twice with one value reads once, so it compares as the
/// URI written with one copy (§19.1.4); one of two values reads as no URI.
#[test]
fn a_parameter_written_twice_compares_as_one_copy() {
    let repeated = "sip:a@example.com;transport=tcp;transport=tcp";
    assert!(equivalent(repeated, "sip:a@example.com;transport=tcp"));
    assert!(!equivalent(repeated, "sip:a@example.com;transport=udp"));
    let two = Uri::parse(&SipStr::owned("sip:a@example.com;transport=tcp;transport=udp"));
    assert!(two.is_err());
}

/// Escaped headers compare case-insensitively but for Call-ID (§20.8).
#[test]
fn an_escaped_call_id_compares_byte_for_byte() {
    assert!(equivalent("sip:a@example.com?Subject=Next", "sip:a@example.com?subject=NEXT"));
    assert!(equivalent("sip:a@example.com?Call-ID=AbC", "sip:a@example.com?call-id=AbC"));
    assert!(!equivalent("sip:a@example.com?Call-ID=AbC", "sip:a@example.com?Call-ID=abc"));
}

#[test]
fn equality_is_the_parts_as_read() {
    let (a, b) =
        (uri("sip:alice@atlanta.com;transport=TCP"), uri("sip:alice@AtLanTa.CoM;Transport=tcp"));
    assert!(a.equivalent(&b));
    assert_ne!(a, b, "== is not §19.1.4");
    assert_eq!(a, uri("sip:alice@atlanta.com;transport=TCP"));
}

/// The scheme is case-insensitive (RFC 3986 §3.1): a `SIP:` Contact names a
/// dialog target.
#[test]
fn an_upper_case_sip_contact_names_a_dialog_target() {
    let raw = "INVITE sip:bob@example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-scheme\r\n\
Max-Forwards: 70\r\n\
From: <sip:alice@example.com>;tag=a1\r\n\
To: <sip:bob@example.com>\r\n\
Call-ID: scheme-1@192.0.2.10\r\n\
CSeq: 1 INVITE\r\n\
Contact: <SIP:alice@192.0.2.10:5060>\r\n\
Content-Length: 0\r\n\r\n";
    if let Err(e) = CustomParser::new().parse(raw.as_bytes()) {
        panic!("{}", e.reason);
    }
}

fn reproduces(a: &str, b: &str) -> bool {
    let (a, b) = (uri(a), uri(b));
    let forward = a.reproduces(&b);
    assert_eq!(forward, b.reproduces(&a), "symmetric");
    forward
}

/// Reproducing a URI takes §19.1.4's freedoms of order, case and escaping,
/// and none of its leave to ignore a parameter one side carries alone.
#[test]
fn a_reproduced_uri_keeps_every_parameter() {
    for (a, b) in [
        ("sip:192.0.2.1:5060;transport=udp;ob", "sip:192.0.2.1:5060;ob;transport=UDP"),
        ("sip:%61lice@atlanta.com;transport=TCP", "sip:alice@AtLanTa.CoM;Transport=tcp"),
        ("sip:carol@chicago.com;lr", "sip:carol@chicago.com;LR"),
    ] {
        assert!(reproduces(a, b), "{a} reproduces {b}");
    }
    for (a, b) in [
        ("sip:carol@chicago.com", "sip:carol@chicago.com;newparam=5"),
        ("sip:192.0.2.1:5060;ob", "sip:192.0.2.1:5060"),
        ("sip:192.0.2.1:5060;transport=udp", "sip:192.0.2.1:5060"),
        ("sip:192.0.2.1:5060", "sip:192.0.2.1"),
        ("sip:192.0.2.1:5060;user=phone", "sip:192.0.2.1:5060"),
        ("sip:192.0.2.1;node=1", "sip:192.0.2.1;node=2"),
        ("sip:alice@192.0.2.1", "sip:192.0.2.1"),
    ] {
        assert!(!reproduces(a, b), "{a} does not reproduce {b}");
    }
}
