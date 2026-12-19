//! A body part's `Content-ID` and every reference to it map alike, and
//! nothing else moves with them: the `cid:` URI of a SIP header (RFC 6442
//! Geolocation, RFC 7852 Call-Info), a `mid:` URI's content part and a
//! `multipart/related` `start` (RFC 2387) still name the part they named,
//! whether the anonymiser reads that part or redacts it; a word an id shares
//! with vocabulary stays where it is vocabulary; a redacted part keeps what
//! its reader decides on and nothing else. Every name is invented.

use super::refusal_probe_tests::{document, wire};
use crate::anonymize::anonymize_in;
use crate::fake::address::Scope;
use crate::fake::Seed;
use crate::identities::BodyTypes;
use crate::model::Flows;
use crate::verify::references;

/// A one-INVITE document with `extra` headers whose body is `body` typed
/// `content_type`.
fn typed(extra: &[&str], content_type: &str, body: &str) -> Flows {
    let mut doc = document(extra, "c1@cidhost.callerdom.zz", body);
    let text = wire(&doc).replacen("application/sdp", content_type, 1);
    crate::model::set_wire(&mut doc.legs[0].msgs[0], text.as_bytes());
    doc
}

/// A multipart document of `parts` (each a part's head and content) with
/// `extra` headers.
fn multipart(extra: &[&str], parts: &[&str]) -> Flows {
    let body: String = parts.iter().map(|p| format!("--b\r\n{p}\r\n")).collect();
    typed(extra, "multipart/mixed;boundary=b", &format!("{body}--b--\r\n"))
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

/// One anonymisation: its wire text and its verdict.
struct Anonymised {
    wire: String,
    verdict: crate::verify::verdict::Verdict,
}

fn anonymised(raw: &Flows) -> Anonymised {
    let mut out = raw.clone();
    let plan = crate::testflow::plan();
    let scope = Scope::default();
    let report =
        anonymize_in(&mut out, &plan, &Seed::from_bytes([7; 32]), &scope).expect("anonymises");
    let reading = crate::testflow::reading();
    let verdict = crate::verify::verdict::judge(raw, &out, &plan, &scope, &reading, &report);
    assert_eq!(wire(&out).len(), wire(raw).len(), "the datagram keeps its length");
    Anonymised { wire: wire(&out), verdict }
}

/// An anonymisation that `--verify` accepts.
fn clean(raw: &Flows) -> String {
    let out = anonymised(raw);
    assert_eq!(out.verdict.total(), 0, "{}\n{}", out.verdict.refusal(), out.wire);
    out.wire
}

/// The text between `open` and the next `close` in `wire`.
fn between<'a>(wire: &'a str, open: &str, close: char) -> &'a str {
    let at = wire.find(open).unwrap_or_else(|| panic!("{open} in {wire}")) + open.len();
    wire[at..].split(close).next().expect("a closing byte")
}

/// `raw` with its one datagram's text edited by `edit`.
fn edited(raw: &Flows, edit: impl Fn(&str) -> String) -> Flows {
    let mut out = raw.clone();
    crate::model::set_wire(&mut out.legs[0].msgs[0], edit(&wire(raw)).as_bytes());
    out
}

#[test]
fn a_content_id_and_its_references_map_alike_and_name_no_one() {
    let w = clean(&located());
    for name in ["quintavius", "wendeline", "zorb", "callerdom"] {
        assert!(!w.to_ascii_lowercase().contains(name), "{name} survives:\n{w}");
    }
    let pidf = between(&w, "pidf+xml\r\nContent-ID: <", '>');
    assert_eq!(between(&w, "Geolocation: <cid:", '>'), pidf, "{w}");
    let vendor = between(&w, "order\r\nContent-ID: <", '>');
    assert_eq!(between(&w, "Call-Info: <cid:", '>'), vendor, "{w}");
    let sdp = between(&w, "sdp\r\nContent-ID: <", '>');
    assert_eq!(between(&w, "start=\"<", '>'), sdp, "{w}");
    assert_eq!(between(&w, "X-Item: <mid:", '>').split('/').nth(1), Some(sdp), "{w}");
    assert_ne!(pidf, vendor, "distinct ids stay distinct");
}

#[test]
fn a_redacted_part_keeps_its_disposition_and_mime_version() {
    let w = clean(&located());
    assert!(
        w.contains(
            "Content-Disposition: signal;handling=optional\r\nMIME-Version: 1.0\r\n\r\nxxxxx 0000000"
        ),
        "{w}"
    );
}

#[test]
fn a_short_id_maps_whole() {
    let raw = multipart(
        &["Call-Info: <cid:amy.lee@geo.callerdom.zz>;purpose=info"],
        &["Content-Type: application/vnd.example.order\r\nContent-ID: <amy.lee@geo.callerdom.zz>\r\n\r\norder"],
    );
    let w = clean(&raw);
    assert!(!w.contains("amy") && !w.contains("lee@"), "{w}");
    assert_eq!(between(&w, "cid:", '>'), between(&w, "Content-ID: <", '>'), "{w}");
}

#[test]
fn a_dangling_reference_maps_and_verify_reads_it() {
    let raw = typed(&["Geolocation: <cid:amy.lee@geo.callerdom.zz>"], "application/sdp", "v=0\r\n");
    let w = clean(&raw);
    assert!(!w.contains("amy.lee"), "{w}");
}

#[test]
fn a_number_id_takes_the_number_s_fake() {
    let raw =
        typed(&["Geolocation: <cid:+2861113333@geo.callerdom.zz>"], "application/sdp", "v=0\r\n");
    let w = clean(&raw);
    let from = between(&w, "From: <sip:", '@');
    assert_eq!(between(&w, "Geolocation: <cid:", '@'), from, "{w}");
}

#[test]
fn a_percent_escaped_reference_names_its_part() {
    let raw = multipart(
        &["Geolocation: <cid:loc%414quintavius@geo.callerdom.zz>"],
        &["Content-Type: application/pidf+xml\r\nContent-ID: <locA4quintavius@geo.callerdom.zz>\r\n\r\n<presence/>"],
    );
    let w = clean(&raw);
    let escaped = between(&w, "Geolocation: <cid:", '@');
    let decoded = crate::rewrite::message_ids::percent_decoded(escaped.as_bytes());
    assert_eq!(decoded, between(&w, "Content-ID: <", '@').as_bytes(), "{w}");
}

#[test]
fn a_word_an_id_shares_with_vocabulary_stays_vocabulary() {
    let raw = multipart(
        &["Accept: application/isup, text/plain"],
        &[
            "Content-Type: application/sdp\r\n\r\nv=0",
            "Content-Type: application/isup;version=itu-t92+\r\nContent-ID: <isup@geo.callerdom.zz>\r\n\
             Content-Disposition: signal;handling=optional\r\n\r\nxyz",
        ],
    );
    let w = clean(&raw);
    assert!(w.contains("Accept: application/isup, text/plain\r\n"), "{w}");
    assert!(w.contains("Content-Type: application/isup;version=itu-t92+\r\n"), "{w}");
    let related = typed(
        &[],
        "multipart/related;type=\"application/pidf+xml\";start=\"<pidf@geo.callerdom.zz>\";boundary=b",
        "--b\r\nContent-Type: application/pidf+xml\r\nContent-ID: <pidf@geo.callerdom.zz>\r\n\r\n<presence/>\r\n--b--\r\n",
    );
    let w = clean(&related);
    assert!(w.contains("type=\"application/pidf+xml\""), "{w}");
}

#[test]
fn a_media_type_stays_though_a_name_spells_it() {
    let raw = multipart(
        &["X-Peer: node7.vnd-zorb"],
        &["Content-Type: application/node7.vnd-zorb+xml\r\n\r\n<a/>"],
    );
    let w = clean(&raw);
    assert!(!w.contains("X-Peer: node7.vnd-zorb"), "the vendor header maps:\n{w}");
    assert!(w.contains("Content-Type: application/node7.vnd-zorb+xml\r\n"), "{w}");
}

#[test]
fn an_emergency_call_data_name_is_vocabulary() {
    let raw = typed(
        &[
            "Recv-Info: EmergencyCallData.eCall.MSD",
            "Call-Info: <https://h.callerdom.zz/x>;purpose=EmergencyCallData.ProviderInfo",
        ],
        "application/sdp",
        "v=0\r\n",
    );
    let w = clean(&raw);
    assert!(w.contains("Recv-Info: EmergencyCallData.eCall.MSD\r\n"), "{w}");
    assert!(w.contains(";purpose=EmergencyCallData.ProviderInfo"), "{w}");
}

#[test]
fn a_reference_inside_a_redacted_part_is_redacted_and_expected_nowhere() {
    let pidf = "Content-Type: application/pidf+xml\r\nContent-ID: <loc4quintavius@geo.callerdom.zz>\r\n\r\n<presence/>";
    let in_content = multipart(
        &["Geolocation: <cid:loc4quintavius@geo.callerdom.zz>"],
        &[
            pidf,
            "Content-Type: application/vnd.example.order\r\n\r\n<order ref=\"cid:loc4quintavius@geo.callerdom.zz\"/>",
        ],
    );
    clean(&in_content);
    let in_head = multipart(
        &[],
        &[
            pidf,
            "Content-Type: application/vnd.example.order\r\nX-Ref: <cid:loc4quintavius@geo.callerdom.zz>\r\n\r\norder",
        ],
    );
    clean(&in_head);
}

#[test]
fn a_nested_boundary_with_digits_still_frames_its_parts() {
    let raw = multipart(
        &[],
        &[
            "Content-Type: application/sdp\r\n\r\nv=0",
            "Content-Type: multipart/alternative;boundary=in123456789\r\n\r\n--in123456789\r\n\
             Content-Type: text/plain\r\n\r\nhello\r\n--in123456789--",
        ],
    );
    clean(&raw);
}

#[test]
fn a_digit_run_in_a_media_type_stays() {
    let raw = multipart(
        &[],
        &[
            "Content-Type: application/sdp\r\n\r\nv=0",
            "Content-Type: application/vnd.example.v2026100701\r\n\r\norder",
        ],
    );
    let w = clean(&raw);
    assert!(w.contains("application/vnd.example.v2026100701\r\n"), "{w}");
}

#[test]
fn free_text_in_a_version_a_language_or_a_disposition_is_redacted() {
    for head in [
        "MIME-Version: 1.0 (Zorblat Quintavius)",
        "Content-Disposition: attachment;Quintavius;handling=optional",
        "Content-Language: x-quintavius",
    ] {
        let part = format!("Content-Type: application/vnd.example.order\r\n{head}\r\n\r\norder");
        let w = clean(&multipart(&[], &[&part]));
        assert!(!w.to_ascii_lowercase().contains("quintavius"), "{w}");
    }
    let raw = typed(&["MIME-Version: 1.0 (Zorblat Quintavius)"], "application/sdp", "v=0\r\n");
    let w = clean(&raw);
    assert!(w.contains("MIME-Version: 1.0 (xxxxxxx xxxxxxxxxx)"), "{w}");
}

#[test]
fn the_reference_check_counts_a_reference_that_names_another_part() {
    let raw = located();
    let types = BodyTypes::default();
    assert_eq!(references::broken(&raw, &raw, &types), 0);
    let swapped = edited(&raw, |w| {
        w.replacen("Geolocation: <cid:loc4quintavius@", "Geolocation: <cid:order7wendeline@", 1)
    });
    assert_eq!(references::broken(&raw, &swapped, &types), 1);
}

#[test]
fn the_reference_check_reads_a_message_level_content_id() {
    let raw = typed(
        &[
            "Geolocation: <cid:loc4quintavius@geo.callerdom.zz>",
            "Content-ID: <loc4quintavius@geo.callerdom.zz>",
        ],
        "application/pidf+xml",
        "<presence entity=\"pres:x@h.zz\"/>\r\n",
    );
    let out = edited(&raw, |w| w.replacen("Geolocation: <cid:loc4", "Geolocation: <cid:loc5", 1));
    assert_eq!(references::broken(&raw, &out, &BodyTypes::default()), 1);
}

#[test]
fn the_id_check_counts_an_id_left_in_place() {
    let raw = located();
    assert_eq!(references::ids_in_place(&raw, &raw, &BodyTypes::default()), 8);
}

#[test]
fn the_framing_check_counts_a_part_that_lost_its_handling() {
    let raw = located();
    assert_eq!(references::framing_changed(&raw, &raw), 0);
    let out =
        edited(&raw, |w| w.replacen("signal;handling=optional", "signal;handling=required", 1));
    assert_eq!(references::framing_changed(&raw, &out), 1);
}
