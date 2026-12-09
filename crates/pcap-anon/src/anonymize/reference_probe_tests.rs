//! A body part's `Content-ID` and every reference to it map alike: the
//! `cid:` URI of a SIP header (RFC 6442 Geolocation, RFC 7852 Call-Info), a
//! `mid:` URI's content part and a `multipart/related` `start` (RFC 2387)
//! still name the part they named, whether the anonymiser reads that part
//! or redacts it, and a redacted part keeps its disposition. Every name is
//! invented.

use super::refusal_probe_tests::{document, wire};
use crate::anonymize::anonymize_in;
use crate::fake::address::Scope;
use crate::fake::Seed;
use crate::model::Flows;

/// A one-INVITE document with `extra` headers whose body is `body` typed
/// `content_type`.
fn typed(extra: &[&str], content_type: &str, body: &str) -> Flows {
    let mut doc = document(extra, "c1@cidhost.callerdom.zz", body);
    let text = wire(&doc).replacen("application/sdp", content_type, 1);
    crate::model::set_wire(&mut doc.legs[0].msgs[0], text.as_bytes());
    doc
}

/// A `multipart/related` body of an SDP part the anonymiser reads and a
/// PIDF and a vendor part it redacts (no profile states them), each named
/// by a Content-ID that a header references.
fn located() -> Flows {
    let body = "--b\r\nContent-Type: application/sdp\r\nContent-ID: <sdp1zorb@media.callerdom.zz>\r\n\r\nv=0\r\n\
                --b\r\nContent-Type: application/pidf+xml\r\nContent-ID: <loc4quintavius@geo.callerdom.zz>\r\n\
                Content-Disposition: render;handling=optional\r\n\r\n<presence entity=\"pres:wendeline@callerdom.zz\"/>\r\n\
                --b\r\nContent-Type: application/vnd.example.order\r\nContent-ID: <order7wendeline@geo.callerdom.zz>\r\n\
                Content-Disposition: signal;handling=optional\r\nMIME-Version: 1.0\r\n\r\norder 5550100\r\n--b--\r\n";
    typed(
        &[
            "Geolocation: <cid:loc4quintavius@geo.callerdom.zz>",
            "Call-Info: <cid:order7wendeline@geo.callerdom.zz>;purpose=EmergencyCallData.ProviderInfo",
            "X-Item: <mid:msg9zorb@callerdom.zz/sdp1zorb@media.callerdom.zz>",
        ],
        "multipart/related;type=\"application/sdp\";start=\"<sdp1zorb@media.callerdom.zz>\";boundary=b",
        body,
    )
}

struct Anonymised {
    wire: String,
    verdict: usize,
}

fn anonymised(raw: &Flows) -> Anonymised {
    let mut out = raw.clone();
    let plan = crate::testflow::plan();
    let scope = Scope::default();
    let report =
        anonymize_in(&mut out, &plan, &Seed::from_bytes([7; 32]), &scope).expect("anonymises");
    let reading = crate::testflow::reading();
    let verdict =
        crate::verify::verdict::judge(raw, &out, &plan, &scope, &reading, &report).total();
    assert_eq!(wire(&out).len(), wire(raw).len(), "the datagram keeps its length");
    Anonymised { wire: wire(&out), verdict }
}

/// The text between `open` and the next `close` in `wire`.
fn between<'a>(wire: &'a str, open: &str, close: char) -> &'a str {
    let at = wire.find(open).unwrap_or_else(|| panic!("{open} in {wire}")) + open.len();
    wire[at..].split(close).next().expect("a closing byte")
}

#[test]
fn a_content_id_and_its_references_map_alike_and_name_no_one() {
    let out = anonymised(&located());
    let w = &out.wire;
    for name in ["quintavius", "wendeline", "zorb", "callerdom"] {
        assert!(!w.to_ascii_lowercase().contains(name), "{name} survives:\n{w}");
    }
    let geolocation = between(w, "Geolocation: <cid:", '>');
    let pidf = between(w, "pidf+xml\r\nContent-ID: <", '>');
    assert_eq!(geolocation, pidf, "{w}");
    let vendor = between(w, "order\r\nContent-ID: <", '>');
    assert_eq!(between(w, "Call-Info: <cid:", '>'), vendor, "{w}");
    let sdp = between(w, "sdp\r\nContent-ID: <", '>');
    assert_eq!(between(w, "start=\"<", '>'), sdp, "{w}");
    assert_eq!(between(w, "X-Item: <mid:", '>').split('/').nth(1), Some(sdp), "{w}");
    assert_ne!(pidf, vendor, "distinct ids stay distinct");
    assert_eq!(out.verdict, 0, "{w}");
}

#[test]
fn a_redacted_part_keeps_its_disposition_and_mime_version() {
    let out = anonymised(&located());
    assert!(
        out.wire.contains("Content-Disposition: signal;handling=optional\r\nMIME-Version: 1.0\r\n\r\nxxxxx 0000000"),
        "{}",
        out.wire
    );
}

#[test]
fn the_reference_check_counts_a_reference_that_names_another_part() {
    let raw = located();
    let mut out = raw.clone();
    let broken = wire(&raw).replacen("Geolocation: <cid:loc4", "Geolocation: <cid:loc5", 1);
    crate::model::set_wire(&mut out.legs[0].msgs[0], broken.as_bytes());
    assert_eq!(crate::verify::references::broken(&raw, &raw), 0);
    assert_eq!(crate::verify::references::broken(&raw, &out), 1);
}

#[test]
fn the_framing_check_counts_a_part_that_lost_its_handling() {
    let raw = located();
    let mut out = raw.clone();
    let reframed = wire(&raw).replacen("signal;handling=optional", "signal;handling=required", 1);
    crate::model::set_wire(&mut out.legs[0].msgs[0], reframed.as_bytes());
    assert_eq!(crate::verify::references::framing_changed(&raw, &raw), 0);
    assert_eq!(crate::verify::references::framing_changed(&raw, &out), 1);
}
