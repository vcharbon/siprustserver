//! The probes of a User-to-User payload (RFC 7433): read under the encoding
//! it states or its package's default, hex (RFC 7434 §9), and rewritten, or
//! redacted whole where the tool does not read it. Every value is invented.

use super::refusal_probe_tests::{document, wire};
use super::{anonymize_in, Report};
use crate::fake::address::Scope;
use crate::fake::Seed;
use crate::model::{set_wire, Flows};

/// The header that gives the probes' number a user part, so that its fake is
/// read beside the payload.
const CALLER: &str = "P-Asserted-Identity: <sip:+15552010123@caller-dom.de>";

/// The hex of a protocol discriminator, then `15552010123`.
const HEX: &str = "043135353532303130313233";

fn probe(line: &str) -> Flows {
    document(&[CALLER, line], "c1@cidhost.callerdom.zz", "")
}

fn anonymised(raw: &Flows) -> (Flows, Report) {
    let mut out = raw.clone();
    let plan = crate::testflow::plan();
    let report = anonymize_in(&mut out, &plan, &Seed::from_bytes([9; 32]), &Scope::default())
        .expect("anonymises");
    (out, report)
}

/// What `--verify` counts in `out`, the run's `report` naming its fakes.
fn counted(raw: &Flows, out: &Flows, report: &Report) -> usize {
    let (plan, reading) = (crate::testflow::plan(), crate::testflow::reading());
    crate::verify::verdict::judge(raw, out, &plan, &Scope::default(), &reading, report).total()
}

/// The header line of `text` that opens with `name`.
fn line_of<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines().find(|l| l.starts_with(name)).unwrap_or_else(|| panic!("no {name} in {text}"))
}

/// A payload of hex digits is hex whatever it states: each payload is
/// decoded, and its number takes the fake the user part takes.
#[test]
fn a_payload_of_hex_digits_is_read_as_hex() {
    for (line, payloads) in [
        (format!("User-to-User: {HEX}"), 1),
        (format!("User-to-User: {HEX};purpose=isdn-uui"), 1),
        (format!("User-to-User: {HEX};purpose=other"), 1),
        (format!("User-to-User: {HEX};encoding=other"), 1),
        (format!("User-to-User: \"{HEX}\";encoding=hex"), 1),
        (format!("User-to-User: {HEX};purpose=other, {HEX};encoding=\"hex\""), 2),
        (format!("Refer-To: <sip:fixture@192.0.2.9?User-to-User={HEX}%3Bpurpose%3Disdn-uui>"), 1),
    ] {
        let raw = probe(&line);
        let (out, report) = anonymised(&raw);
        let text = wire(&out);
        let caller = line_of(&text, "P-Asserted-Identity:");
        let fake = &caller["P-Asserted-Identity: <sip:+".len()..][.."15552010123".len()];
        let hex: String = fake.bytes().map(|b| format!("{b:02x}")).collect();
        let written = line_of(&text, line.split(':').next().unwrap());
        assert_eq!(written.matches(&format!("04{hex}")).count(), payloads, "{line}: {written}");
        assert_eq!(written.len(), line.len(), "{line}: {written}");
        assert_eq!(counted(&raw, &out, &report), 0, "{line}: {written}");
    }
}

/// Each header line whose payload the tool does not read, and what the
/// redaction makes of it: hex digits become zeros, in any other payload a
/// letter `x` and a digit `0`, the width and the parameters kept.
const UNREAD: &[(&str, &str)] = &[
    ("User-to-User: 5552010123", "User-to-User: 0000000000"),
    ("User-to-User: 5552010123;encoding=other", "User-to-User: 0000000000;encoding=other"),
    ("User-to-User: 555201012;encoding=hex", "User-to-User: 000000000;encoding=hex"),
    ("User-to-User: BAMfAQ==;encoding=base64", "User-to-User: xxxxxx==;encoding=base64"),
    (
        "User-to-User: alicia.deskbox-7;purpose=isdn-uui",
        "User-to-User: xxxxxx.xxxxxxx-0;purpose=isdn-uui",
    ),
    ("User-to-User: \"Alicia, 5552010123\"", "User-to-User: \"xxxxxx, 0000000000\""),
    ("User-to-User: 00;encoding=hex, INVITE", "User-to-User: 00;encoding=hex, xxxxxx"),
    (
        "Refer-To: <sip:fixture@192.0.2.9?User-to-User=alicia%2Fdeskbox%3Bencoding%3Dother>",
        "?User-to-User=xxxxxx%2Fxxxxxxx%3Bencoding%3Dother>",
    ),
    (
        "Refer-To: <sip:fixture@192.0.2.9?User-to-User=04%33%35%33%35353532%3Bencoding%3Dhex>",
        "?User-to-User=00%30%30%30%30000000%3Bencoding%3Dhex>",
    ),
];

/// A payload the tool does not read is redacted where it stands, and nowhere
/// does a word it spells change: the method, a user part.
#[test]
fn a_payload_the_tool_does_not_read_is_redacted_whole() {
    for (line, redacted) in UNREAD {
        let raw = probe(line);
        let (out, report) = anonymised(&raw);
        let text = wire(&out);
        assert!(text.contains(&format!("{redacted}\r\n")), "{line}:\n{text}");
        assert!(text.starts_with("INVITE sip:+28"), "{text}");
        assert_eq!(text.len(), wire(&raw).len(), "{line}");
        assert_eq!(counted(&raw, &out, &report), 0, "{line}:\n{text}");
    }
    let (out, _) = anonymised(&document(
        &["P-Asserted-Identity: <sip:5592@caller-dom.de>", "User-to-User: 5592"],
        "c1@cidhost.callerdom.zz",
        "",
    ));
    let text = wire(&out);
    assert!(text.contains("User-to-User: 0000\r\n"), "{text}");
    let private =
        crate::fake::fake_for(&crate::testflow::plan(), &Seed::from_bytes([9; 32]), "5592");
    assert!(text.contains(&format!("<sip:{private}@")), "{text}");
}

/// A number in a parameter beside the payload, written only there, is mapped.
#[test]
fn a_number_beside_the_payload_is_mapped() {
    let raw = probe("User-to-User: 00;encoding=hex;ref=15553334444");
    let (out, report) = anonymised(&raw);
    let text = wire(&out);
    assert!(!text.contains("5553334444"), "{text}");
    assert_eq!(counted(&raw, &out, &report), 0, "{text}");
}

#[test]
fn verify_counts_a_payload_left_as_captured() {
    for (line, _) in UNREAD {
        let raw = probe(line);
        let (mut out, report) = anonymised(&raw);
        let text = wire(&out);
        let name = line.split(':').next().unwrap();
        let left = text.replace(line_of(&text, name), line);
        set_wire(&mut out.legs[0].msgs[0], left.as_bytes());
        assert!(counted(&raw, &out, &report) > 0, "{line}");
    }
}

/// A leg correlated by the header keeps its token equal to the value on the
/// wire, and a token that only holds the payload's characters is its own.
#[test]
fn a_correlation_token_is_redacted_as_its_header_value() {
    let value = "alicia.deskbox-7;purpose=isdn-uui";
    let mut raw = probe(&format!("User-to-User: {value}"));
    raw.legs[0].tokens = vec![value.to_string(), "alicia.deskbox-77".to_string()];
    let (out, _) = anonymised(&raw);
    assert_eq!(
        out.legs[0].tokens,
        ["xxxxxx.xxxxxxx-0;purpose=isdn-uui", "alicia.deskbox-77"],
        "{}",
        wire(&out)
    );
}

/// Decimal digits under no stated encoding are a number as likely as hex:
/// read as hex only where their text carries a number of its own, redacted
/// where it spells chance letters (`UR2BR`).
#[test]
fn a_decimal_payload_whose_hex_spells_no_number_is_redacted() {
    for line in ["User-to-User: 5552324252", "User-to-User: 5552324252;purpose=isdn-uui"] {
        let raw = probe(line);
        let (mut out, report) = anonymised(&raw);
        let text = wire(&out);
        assert!(text.contains(&line.replace("5552324252", "0000000000")), "{text}");
        assert_eq!(counted(&raw, &out, &report), 0, "{text}");
        let left = text.replace(line_of(&text, "User-to-User"), line);
        set_wire(&mut out.legs[0].msgs[0], left.as_bytes());
        assert!(counted(&raw, &out, &report) > 0, "{line}");
    }
}
