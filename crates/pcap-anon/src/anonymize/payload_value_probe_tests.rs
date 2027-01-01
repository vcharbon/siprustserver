//! The probes of a User-to-User value as a whole: what stands beside its
//! payload — another parameter, a bare token — goes as the payload does, and
//! a value goes whichever way a datagram writes the name ahead of it. The
//! payload check counts each one left as captured. Every value is invented.

use super::payload_probe_tests::{anonymised, verdict};
use super::refusal_probe_tests::{document, wire};

/// `line` once rewritten, its document counted clean by `--verify`, and
/// counted by the payload check with the rewrite left out.
fn rewritten(line: &str) -> String {
    let raw = document(&[line], "c1@cidhost.callerdom.zz", "");
    let (out, report) = anonymised(&raw);
    let text = wire(&out);
    let at = wire(&raw).lines().position(|l| l == line).expect("the line");
    let written = text.lines().nth(at).expect("the line").to_string();
    let counts = verdict(&raw, &out, &report);
    assert_eq!(counts.total(), 0, "{line}: {written}: {counts:?}");
    assert!(verdict(&raw, &raw, &report).unread_payloads > 0, "left as captured: {line}");
    written
}

/// Each line whose value is `value`, and the same with `redacted`.
fn goes(line: impl Fn(&str) -> String, value: &str, redacted: &str) {
    assert_eq!(rewritten(&line(value)), line(redacted));
}

/// Values of more than a payload, and what is left of each.
const VALUES: &[(&str, &str)] = &[
    (
        "WX=7;NUM=5552010123;KEY=55501;WHO=Fakeperson;purpose=isdn-uui;encoding=hex",
        "xx=0;xxx=0000000000;xxx=00000;xxx=xxxxxxxxxx;purpose=isdn-uui;encoding=hex",
    ),
    ("00;encoding=hex;tag=0a55b66c550d", "00;encoding=hex;xxx=0x00x00x000x"),
    ("00;fakeperson;encoding=hex", "00;xxxxxxxxxx;encoding=hex"),
    ("00;encoding=hex,00;who=dave", "00;encoding=hex,00;xxx=xxxx"),
    ("00;content=5552010123", "00;xxxxxxx=0000000000"),
    ("00;purpose=dave@desk", "00;xxxxxxx=xxxx@xxxx"),
];

#[test]
fn every_parameter_of_a_header_value_goes_but_the_standard_ones() {
    for (value, redacted) in VALUES {
        goes(|v| format!("User-to-User: {v}"), value, redacted);
    }
    goes(
        |v| format!("User-to-User: {v}"),
        "00;content=\"Alicia Fakeperson\";who=\"dave; 55501\"",
        "00;xxxxxxx=\"xxxxxx xxxxxxxxxx\";xxx=\"xxxx; 00000\"",
    );
}

#[test]
fn every_parameter_of_an_escaped_value_goes_but_the_standard_ones() {
    let escaped = |v: &str| {
        let v = v.replace(';', "%3B").replace('=', "%3D").replace(',', "%2C").replace('@', "%40");
        format!("Refer-To: <sip:192.0.2.9?User-to-User={v}>")
    };
    for (value, redacted) in VALUES {
        goes(escaped, value, redacted);
        goes(|v| format!("Refer-To: <sip:192.0.2.9?User-to-User={v}>"), value, redacted);
    }
}

/// The hex of `John`, and its mask.
const JOHN: (&str, &str) = ("4a6f686e", "00000000");

#[test]
fn a_value_goes_whatever_stands_ahead_of_the_name() {
    for form in [
        "X-User-to-User: {};encoding=hex",
        "Refer-To: <sip:192.0.2.9?X-User-to-User={}%3Bencoding%3Dhex>",
        "Refer-To: <sip:192.0.2.9;User-to-User={}>",
        "Refer-To: <sip:192.0.2.9?a=1&amp;User-to-User={}>",
        "Refer-To: <sip:192.0.2.9?Referred-By=%3Csip:192.0.2.9%253FUser-to-User%253D{}%3E>",
    ] {
        goes(|v| form.replace("{}", v), JOHN.0, JOHN.1);
    }
    goes(
        |v| format!("Refer-To: <sip:192.0.2.9?User-to-User={v};encoding=text>"),
        "Alicia Fakeperson",
        "xxxxxx xxxxxxxxxx",
    );
}
