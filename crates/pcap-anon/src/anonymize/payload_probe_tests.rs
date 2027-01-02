//! The probes of what a User-to-User payload (RFC 7433) may keep: one that
//! says nothing but numbers the plan maps, behind an optional protocol
//! discriminator, is rewritten where it stands, and any other content goes
//! whole, its width kept. Each is read, rewritten and checked wherever a
//! payload stands. Every value is invented.

use super::refusal_probe_tests::{document, wire};
use super::{anonymize_in, Report};
use crate::fake::address::Scope;
use crate::fake::Seed;
use crate::model::{set_wire, Flows};
use crate::verify::verdict::{judge, Verdict};

const CALLER: &str = "P-Asserted-Identity: <sip:+15552010123@caller-dom.de>";

/// The hex of a protocol discriminator, then `15552010123`.
const HEX: &str = "043135353532303130313233";

fn probe(line: &str) -> Flows {
    document(&[CALLER, line], "c1@cidhost.callerdom.zz", "")
}

pub(super) fn anonymised(raw: &Flows) -> (Flows, Report) {
    let mut out = raw.clone();
    let plan = crate::testflow::plan();
    let report = anonymize_in(&mut out, &plan, &Seed::from_bytes([9; 32]), &Scope::default())
        .expect("anonymises");
    (out, report)
}

/// What `--verify` counts in `out`, the run's `report` naming its fakes.
pub(super) fn verdict(raw: &Flows, out: &Flows, report: &Report) -> Verdict {
    let (plan, reading) = (crate::testflow::plan(), crate::testflow::reading());
    judge(raw, out, &plan, &Scope::default(), &reading, report)
}

fn line_of<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines().find(|l| l.starts_with(name)).unwrap_or_else(|| panic!("no {name} in {text}"))
}

/// The header line `line` became, its document counted clean by `--verify`
/// and the payload check alone counting the line once it is put back.
fn rewritten(line: &str) -> (String, String) {
    let raw = probe(line);
    let (mut out, report) = anonymised(&raw);
    let text = wire(&out);
    let name = line.split(':').next().expect("a name");
    let written = line_of(&text, name).to_string();
    let counts = verdict(&raw, &out, &report);
    assert_eq!(counts.total(), 0, "{line}: {written}: {counts:?}");
    assert_eq!(written.len(), line.len(), "{line}: {written}");
    let left = text.replace(&written, line);
    set_wire(&mut out.legs[0].msgs[0], left.as_bytes());
    assert!(verdict(&raw, &out, &report).unread_payloads > 0, "left as captured: {line}");
    let caller = line_of(&text, "P-Asserted-Identity:");
    (written, caller["P-Asserted-Identity: <sip:+".len()..][.."15552010123".len()].to_string())
}

fn hex(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

/// Every payload of a URI header takes the fake the user part takes: in a URI
/// of any scheme, its parameters and its list escaped or not, quoted, and in
/// a header escaped inside another.
#[test]
fn a_number_is_mapped_wherever_a_payload_stands() {
    for (line, payloads) in [
        (format!("Refer-To: <sip:fixture@192.0.2.9?User-to-User={HEX};encoding=hex>"), 1),
        (format!("Referred-By: <sip:fixture@192.0.2.9?User-to-User={HEX};purpose=isdn-uui>"), 1),
        (format!("X-Vendor: <sip:fixture@192.0.2.9?User-to-User={HEX};encoding=hex>"), 1),
        (format!("Call-Info: <http://192.0.2.9/x?a=1&User-to-User={HEX}>"), 1),
        (format!("Call-Info: <http://192.0.2.9/x?a=1&User-to-User={HEX};encoding=hex>"), 1),
        (format!("Refer-To: sip:fixture@192.0.2.9?User-to-User={HEX}"), 1),
        (
            format!(
                "Refer-To: <sip:fixture@192.0.2.9?User-to-User={HEX}%3Bencoding%3Dhex%2C{HEX}%3Bencoding%3Dhex>"
            ),
            2,
        ),
        (
            format!("Refer-To: <sip:fixture@192.0.2.9?User-to-User={HEX}%3Bencoding%3Dhex,{HEX}>"),
            2,
        ),
        (
            format!("Refer-To: <sip:fixture@192.0.2.9?User-to-User=%22{HEX}%22%3Bencoding%3Dhex>"),
            1,
        ),
        (format!("Refer-To: <sip:fixture@192.0.2.9?User-to-User=\"{HEX}\">"), 1),
        (format!("Refer-To: <sip:fixture@192.0.2.9?User%2Dto%2DUser={HEX}>"), 1),
        (
            format!(
                "Refer-To: <sip:fixture@192.0.2.9?Referred-By=%3Csip%3Aa%40192.0.2.8%3FUser-to-User%3D{HEX}%3E>"
            ),
            1,
        ),
    ] {
        let (written, fake) = rewritten(&line);
        let count = written.matches(&format!("04{}", hex(&fake))).count();
        assert_eq!(count, payloads, "{line}: {written}");
    }
}

/// What a payload keeps beside its numbers: one discriminator byte, and the
/// punctuation between them.
#[test]
fn numbers_keep_the_discriminator_and_the_punctuation_around_them() {
    for (said, says) in [
        ("15552010123", "{}"),
        ("+15552010123", "+{}"),
        ("[[15552010123]]", "[[{}]]"),
        ("15552010123|15552010123#", "{}|{}#"),
    ] {
        let (written, fake) = rewritten(&format!("User-to-User: {said};encoding=text"));
        let says = says.replace("{}", &fake);
        assert_eq!(written, format!("User-to-User: {says};encoding=text"));
        let (written, _) = rewritten(&format!("User-to-User: 04{};encoding=hex", hex(said)));
        assert_eq!(written, format!("User-to-User: 04{};encoding=hex", hex(&says)));
    }
}

/// A payload that says anything else, as its text, its hex and its base64.
#[test]
fn a_payload_that_says_more_than_numbers_goes_whole() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    for (said, text) in [
        ("Alicia Fakeperson", "xxxxxx xxxxxxxxxx"),
        ("06 11 14 44 4 55", "00 00 00 00 0 00"),
        ("+1 555 201 01 23", "+0 000 000 00 00"),
        ("555-2010-1234", "000-0000-0000"),
        ("cli=+15552010123", "xxx=+00000000000"),
        ("15552010123 desk", "00000000000 xxxx"),
        ("sip:alicia@pc7.notreal-op.zz", "xxx:xxxxxx@xx0.xxxxxxx-xx.xx"),
        ("15552010123, line 12", "00000000000, xxxx 00"),
    ] {
        let (written, _) = rewritten(&format!("User-to-User: \"{said}\";encoding=text"));
        assert_eq!(written, format!("User-to-User: \"{text}\";encoding=text"));
        let spelt = hex(said);
        let (written, _) = rewritten(&format!("User-to-User: 04{spelt};encoding=hex"));
        let zeros = "0".repeat(2 + spelt.len());
        assert_eq!(written, format!("User-to-User: {zeros};encoding=hex"), "{said}");
        let encoded = STANDARD.encode(said);
        let (written, _) = rewritten(&format!("User-to-User: {encoded};encoding=base64"));
        let payload = &written["User-to-User: ".len()..][..encoded.len()];
        assert!(
            payload.bytes().all(|b| matches!(b, b'x' | b'0' | b'=' | b'+' | b'/')),
            "{written}"
        );
    }
}

/// Decimal digits that state hex and decode to letters are a number written
/// in clear under the wrong parameter.
#[test]
fn decimal_digits_stated_as_hex_that_spell_no_number_go() {
    let (written, _) = rewritten("User-to-User: 0645326778;encoding=hex");
    assert_eq!(written, "User-to-User: 0000000000;encoding=hex");
}

/// A quoted text payload is redacted between its quotes, and counted when it
/// is not.
#[test]
fn a_quoted_text_payload_is_masked() {
    let (written, _) = rewritten("User-to-User: \"Alicia Deskbox\";encoding=text");
    assert_eq!(written, "User-to-User: \"xxxxxx xxxxxxx\";encoding=text");
}

/// A leg correlated by the header keeps its token equal to the value on the
/// wire, one the tool maps and one it redacts.
#[test]
fn a_correlation_token_follows_its_payload() {
    for value in [
        format!("{HEX};encoding=hex"),
        "15552010123;encoding=text".to_string(),
        "\"Alicia 15552010123\";encoding=text".to_string(),
    ] {
        let mut raw = probe(&format!("User-to-User: {value}"));
        raw.legs[0].tokens = vec![value.clone()];
        let (out, _) = anonymised(&raw);
        let text = wire(&out);
        let written = &line_of(&text, "User-to-User: ")["User-to-User: ".len()..];
        assert_ne!(written, value);
        assert!(!written.contains("licia"), "{written}");
        assert_eq!(out.legs[0].tokens, [written]);
    }
}

/// A datagram the parser refuses is rewritten and checked payload by payload
/// too.
#[test]
fn a_payload_of_a_datagram_that_does_not_parse_goes_too() {
    let line = "User-to-User: 04416c69636961;encoding=hex";
    let mut raw = probe(line);
    let broken = wire(&raw).replace("INVITE sip:", "INVITE-sip:");
    assert!(sip_message::read_stored(broken.as_bytes()).is_err());
    set_wire(&mut raw.legs[0].msgs[0], broken.as_bytes());
    let (out, _) = anonymised(&raw);
    let text = wire(&out);
    assert!(text.contains("User-to-User: 00000000000000;encoding=hex\r\n"), "{text}");
}
