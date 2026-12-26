//! Message bodies and session descriptions. `sdp()` is the single decision point
//! of an offer: a row states what it returns on a valid body, or that ingress
//! refuses the body's framing. The description rows state what RFC 8866 and
//! RFC 3264 say of a value.

use sip_message::sdp::validate_offer_answer_body;
use sip_message::{
    decompose_multipart, extract_direction, parse_origin, parse_sdp_body, sdp_media_equivalent,
    stamp_session, write_check, LocatedPart, RefusalAnswer, SdpDirection, SipMessage,
};

use super::break_rule::refused;
use super::message::{read, Template};
use super::ratchet::{settle, Row};

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
                   m=audio 49170 RTP/AVP 0\r\n";

/// An INVITE carrying `body` under `content_type`, and any further lines.
fn invite(content_type: &str, lines: &[&str], body: impl Into<Vec<u8>>) -> Template {
    let template = Template::request("INVITE").add(format!("Content-Type: {content_type}"));
    lines.iter().fold(template, |t, line| t.add(*line)).body(body)
}

fn sdp_of(raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    match read(raw) {
        Ok(SipMessage::Request(r)) => Ok(r.sdp().map(<[u8]>::to_vec)),
        Ok(SipMessage::Response(r)) => Ok(r.sdp().map(<[u8]>::to_vec)),
        Err(e) => Err(e.reason),
    }
}

/// `sdp()` of the message reads the session description.
fn offers(name: &str, template: Template) -> Row {
    let outcome = sdp_of(&template.bytes()).and_then(|sdp| match sdp {
        Some(found) if found == SDP.as_bytes() => Ok(()),
        Some(found) => Err(format!("read {:?}", String::from_utf8_lossy(&found))),
        None => Err("no offer".to_string()),
    });
    Row::new(format!("body/{name}"), outcome)
}

/// `sdp()` of the message reads no session description.
fn offers_nothing(name: &str, template: Template) -> Row {
    let outcome = sdp_of(&template.bytes()).and_then(|sdp| match sdp {
        None => Ok(()),
        Some(found) => Err(format!("read {:?}", String::from_utf8_lossy(&found))),
    });
    Row::new(format!("body/{name}"), outcome)
}

/// Ingress refuses the request for the rule `because` names (one of its
/// `|`-separated words in the reason), and answers it `400`.
fn answered(name: &str, because: &str, template: Template) -> Row {
    let raw = template.bytes();
    let outcome = refused(&raw, true, Some(because)).and_then(|()| match read(&raw) {
        Err(e) if e.answer == RefusalAnswer::InvalidRequest => Ok(()),
        Err(e) => Err(format!("answered {:?}: {}", e.answer, e.reason)),
        Ok(_) => Err("accepted".to_string()),
    });
    Row::new(format!("body/{name}"), outcome)
}

/// Ingress refuses the request for a content coding it does not decode, and
/// answers it `415` (RFC 3261 §8.2.3).
fn answered_415(name: &str, template: Template) -> Row {
    let raw = template.bytes();
    let outcome = refused(&raw, true, Some("Content-Encoding")).and_then(|()| match read(&raw) {
        Err(e) if e.answer == RefusalAnswer::UnsupportedEncoding => Ok(()),
        Err(e) => Err(format!("answered {:?}: {}", e.answer, e.reason)),
        Ok(_) => Err("accepted".to_string()),
    });
    Row::new(format!("body/{name}"), outcome)
}

/// Ingress refuses the request for a session description it requires under a
/// disposition the stack does not serve for one, and answers it `415` (RFC 3261 §8.2.3, RFC 5621 §8.1).
fn answered_415_disposition(name: &str, template: Template) -> Row {
    let outcome = match read(&template.bytes()) {
        Err(e) if e.answer == RefusalAnswer::UnsupportedDisposition => Ok(()),
        Err(e) => Err(format!("answered {:?}: {}", e.answer, e.reason)),
        Ok(_) => Err("accepted".to_string()),
    };
    Row::new(format!("body/{name}"), outcome)
}

/// A bare description disposed `disposition` in a request of `method`.
fn disposed(method: &str, disposition: &str) -> Template {
    let template = Template::request(method).add("Content-Type: application/sdp");
    template.add(format!("Content-Disposition: {disposition}")).body(SDP)
}

/// What ingress makes of a description by its disposition type, its handling
/// and the message it rides (RFC 3261 §20.11, RFC 5621 §8.1 to §8.3).
fn disposition_rows() -> Vec<Row> {
    let part = sdp_part();
    let unknown = "Content-Disposition: x-none;handling=required";
    let framed = |kind: &str, lines: &[&str]| {
        let body = format!("--b\r\n{unknown}\r\n{part}\r\n--b--\r\n");
        invite(&format!("multipart/{kind};boundary=b"), lines, body)
    };
    let nested_in = |head: &str| {
        mixed(&format!(
            "--b\r\n{head}Content-Type: multipart/mixed;boundary=c\r\n\r\n\
             --c\r\n{unknown}\r\n{part}\r\n--c--\r\n\r\n--b--\r\n"
        ))
    };
    let answer = Template::response(200, "INVITE").add("Content-Type: application/sdp");
    let mut rows = vec![
        offers_nothing("unknown-disposition-required-200", answer.add(unknown).body(SDP)),
        answered_415_disposition("unknown-disposition-no-handling", disposed("INVITE", "x-none")),
        answered_415_disposition(
            "unknown-disposition-other-handling",
            disposed("INVITE", "x-none;handling=x-other"),
        ),
        answered_415_disposition("unknown-disposition-part", framed("mixed", &[])),
        answered_415_disposition("unknown-disposition-part-of-a-related", framed("related", &[])),
        answered_415_disposition("unknown-disposition-nested-part", nested_in("")),
        answered_415_disposition(
            "unknown-disposition-beside-the-session",
            mixed(&format!("--b\r\n{part}\r\n--b\r\n{unknown}\r\n{part}\r\n--b--\r\n")),
        ),
        offers_nothing(
            "unknown-disposition-optional",
            disposed("INVITE", "x-none;HANDLING=Optional"),
        ),
        offers_nothing(
            "unknown-disposition-part-of-an-optional-body",
            framed("mixed", &["Content-Disposition: render;handling=optional"]),
        ),
        offers_nothing(
            "unknown-disposition-part-of-an-optional-part",
            nested_in("Content-Disposition: render;handling=optional\r\n"),
        ),
        offers_nothing("unknown-disposition-alternative", framed("alternative", &[])),
        offers_nothing(
            "unknown-disposition-of-another-type",
            invite("text/plain", &[unknown], "hi"),
        ),
        offers(
            "unknown-disposition-of-another-type-beside-the-session",
            mixed(&format!("--b\r\n{unknown}\r\n\r\nhi\r\n--b\r\n{part}\r\n--b--\r\n")),
        ),
        offers(
            "unknown-disposition-of-the-container",
            invite("multipart/mixed;boundary=b", &[unknown], format!("--b\r\n{part}\r\n--b--\r\n")),
        ),
        offers("session-in-another-case", disposed("INVITE", "SESSION;handling=required")),
    ];
    rows.push(offers_nothing(
        "unknown-disposition-optional-quoted",
        disposed("INVITE", "x-none;handling=\"optional\""),
    ));
    let empty = format!("{unknown}\r\nContent-Type: application/sdp\r\n\r\n");
    rows.push(offers(
        "unknown-disposition-of-an-empty-part",
        mixed(&format!("--b\r\n{empty}\r\n--b\r\n{part}\r\n--b--\r\n")),
    ));
    for method in ["INVITE", "UPDATE"] {
        let name = format!("unknown-disposition-required-{method}");
        rows.push(answered_415_disposition(&name, disposed(method, "x-none;handling=required")));
    }
    for method in ["PRACK", "ACK", "BYE", "INFO", "MESSAGE"] {
        let name = format!("unknown-disposition-required-{method}");
        rows.push(offers_nothing(&name, disposed(method, "x-none;handling=required")));
    }
    for served in ["early-session", "by-reference"] {
        let name = format!("disposition-{served}");
        let template = disposed("INVITE", &format!("{served};handling=required"));
        rows.push(offers_nothing(&name, template));
    }
    let other = "render signal icon alert Info-Package recipient-list recipient-list-history \
                 recording-session aib notification inline attachment form-data";
    for other in other.split_whitespace() {
        let name = format!("disposition-{other}");
        rows.push(answered_415_disposition(&name, disposed("INVITE", other)));
    }
    rows
}

/// The reason words of each body rule ingress applies.
const NO_DELIMITER: &str = "is no delimiter line";
const BARE_BREAK: &str = "follows a bare lf or cr";
const SHARED_BREAK: &str = "shares its crlf";
const PAST_CLOSE: &str = "past the close delimiter";
const OTHER_CASE: &str = "boundary in another case";
const PART_HEAD: &str = "part header line is no field";
const TWICE: &str = "more than once";
const BOUNDARY_FORM: &str = "1 to 70 bchars";
const HEADER_READ: &str = "content-type|boundary";

fn mixed(parts: &str) -> Template {
    invite("multipart/mixed;boundary=b", &[], parts)
}

fn sdp_part() -> String {
    format!("Content-Type: application/sdp\r\n\r\n{SDP}")
}

/// The body rows, in groups: the framing of RFC 2046 §5.1.1 (a delimiter is
/// a line, recognised by its start, so a line that starts with one and is
/// none leaves no reading, and a body closes); part heads of fields, each a
/// header line a writer could write (RFC 2045 §3, RFC 2046 §5.1), stating
/// its type, disposition and transfer encoding once; a body or part the
/// stack reads coded as it is read (RFC 2045 §6.2, §6.4, RFC 5621 §3.2); no content
/// coding decoded, and none of a body or part the stack does not read refused (RFC 3261
/// §8.2.3).
fn body_rows() -> Vec<Row> {
    let part = sdp_part();
    let long = "b".repeat(80);
    let alternative = |parts: &str| invite("multipart/alternative;boundary=b", &[], parts);
    let other_sdp = SDP.replace("49170", "40000");
    let head_line = |line: &str| mixed(&format!("--b\r\n{line}\r\n{part}\r\n--b--\r\n"));
    let nested_under_c = |inner: &str| {
        mixed(&format!(
            "--b\r\nContent-Type: multipart/mixed;boundary=c\r\n\r\n{inner}\r\n--b--\r\n"
        ))
    };
    let sdp_coded = |encoding: &str| {
        mixed(&format!("--b\r\nContent-Transfer-Encoding: {encoding}\r\n{part}\r\n--b--\r\n"))
    };
    vec![
        // A body that frames its description as RFC 2046 §5.1 and RFC 5621 say.
        offers("bare-description", invite("application/sdp", &[], SDP)),
        offers("one-part", mixed(&format!("--b\r\n{part}\r\n--b--\r\n"))),
        offers("preamble", mixed(&format!("a preamble\r\n--b\r\n{part}\r\n--b--\r\n"))),
        offers("preamble-and-epilogue", mixed(&format!("a preamble\r\n--b\r\n{part}\r\n--b--\r\nan epilogue\r\n"))),
        offers("head-starts-with-a-blank-line", mixed(&format!("\r\n--b\r\n{part}\r\n--b--\r\n"))),
        offers("padding-on-the-delimiter", mixed(&format!("--b  \t\r\n{part}\r\n--b-- \t\r\n"))),
        offers("session-required-on-the-multipart", invite(
            "multipart/mixed;boundary=b",
            &["Content-Disposition: session;handling=required"],
            format!("--b\r\n{part}\r\n--b--\r\n"),
        )),
        offers("session-part", mixed(&format!("--b\r\nContent-Disposition: session;handling=required\r\n{part}\r\n--b--\r\n"))),
        // RFC 3261 §25.1: SLASH = SWS "/" SWS.
        offers("spaces-around-the-slash", invite("application / sdp", &[], SDP)),
        offers("media-type-case", invite("APPLICATION/SDP", &[], SDP)),
        Row::new("body/delimiter-text-inside-a-line".to_string(), inside_a_line()),
        answered("line-starting-with-the-delimiter", NO_DELIMITER, mixed(&format!("--b\r\nContent-Type: application/sdp\r\n\r\n{SDP}--bb\r\n\r\n--b--\r\n"))),
        answered("text-after-a-close-before-the-close", NO_DELIMITER, alternative(&format!("--b\r\n{part}\r\n--b--x\r\n--b\r\nContent-Type: application/sdp\r\n\r\n{other_sdp}\r\n--b--\r\n"))),
        answered("delimiter-line-ended-by-lf", NO_DELIMITER, mixed(&format!("--b\nContent-Type: application/sdp\n\n{SDP}\n--b--\n"))),
        answered("delimiter-after-a-bare-lf", BARE_BREAK, alternative(&format!("--b\r\n{part}\n--b\r\nContent-Type: application/sdp\r\n\r\n{other_sdp}\r\n--b--\r\n"))),
        answered("delimiter-after-a-bare-cr", BARE_BREAK, alternative(&format!("--b\r\n{part}\r--b\r\nContent-Type: application/sdp\r\n\r\n{other_sdp}\r\n--b--\r\n"))),
        answered("nested-delimiter-after-a-bare-lf", BARE_BREAK, nested_under_c(&format!("--c\r\n{part}\n--c\r\n{part}\r\n--c--\r\n"))),
        answered("first-delimiter-closes", "opens a part", mixed(&format!("--b--\r\n--b\r\n{part}\r\n--b--\r\n"))),
        answered("two-delimiters-on-one-crlf", SHARED_BREAK, mixed(&format!("--b\r\n--b\r\n{part}\r\n--b--\r\n"))),
        answered("no-closing-delimiter", "no close delimiter", mixed(&format!("--b\r\n{part}"))),
        answered("description-in-the-epilogue", PAST_CLOSE, mixed(&format!("--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--\r\n--b\r\n{part}"))),
        answered("close-in-the-epilogue", PAST_CLOSE, mixed(&format!("--b\r\n{part}\r\n--b--\r\n--b--\r\n"))),
        offers("delimiter-text-in-the-epilogue", mixed(&format!("--b\r\n{part}\r\n--b--\r\nsee --b\r\n"))),
        answered("delimiter-in-another-case", OTHER_CASE, invite("multipart/mixed;boundary=Ab", &[], format!("--Ab\r\nContent-Type: text/plain\r\n\r\nhi\r\n--AB\r\n{part}\r\n--Ab--\r\n"))),
        answered("control-byte-in-the-preamble", "control byte", mixed(&format!("pre\0amble\r\n--b\r\n{part}\r\n--b--\r\n"))),
        answered("control-byte-in-the-epilogue", "control byte", mixed(&format!("--b\r\n{part}\r\n--b--\r\nepi\x07logue\r\n"))),
        offers("folded-part-header", mixed(&format!("--b\r\nContent-Type:\r\n application/sdp\r\n\r\n{SDP}\r\n--b--\r\n"))),
        offers("folded-part-subtype", mixed(&format!("--b\r\nContent-Type: application/\r\n sdp\r\n\r\n{SDP}\r\n--b--\r\n"))),
        offers("part-content-length", mixed(&format!("--b\r\nContent-Length: {}\r\n{part}\r\n--b--\r\n", SDP.len()))),
        answered("part-content-length-off-the-framing", "content-length", mixed(&format!("--b\r\nContent-Length: {}\r\n{part}\r\n--b--\r\n", SDP.len() + 1))),
        offers_nothing("part-compact-type-is-opaque", mixed(&format!("--b\r\nc: application/sdp\r\n\r\n{SDP}\r\n--b--\r\n"))),
        offers("part-mime-version", head_line("MIME-Version: 1.0")),
        offers_nothing("continuation-is-no-header", mixed(&format!("--b\r\nX-Note: first\r\n Content-Type: application/sdp\r\n\r\n{SDP}\r\n--b--\r\n"))),
        offers_nothing("part-with-no-headers-is-text", mixed(&format!("--b\r\n\r\nContent-Type: application/sdp\r\n\r\n{SDP}\r\n--b--\r\n"))),
        Row::new("body/part-with-no-headers-keeps-its-content".to_string(), part_content("--b\r\n\r\nline one\r\n\r\nline: three\r\n--b--\r\n", "line one\r\n\r\nline: three")),
        Row::new("body/part-with-headers-only-keeps-its-type".to_string(), part_type("--b\r\nContent-Type: application/x\r\nContent-ID: <p1>\r\n--b--\r\n", "application/x")),
        answered("part-head-bare-lf", PART_HEAD, head_line("X-A: a\nInjected: 1")),
        answered("part-head-bare-cr", PART_HEAD, head_line("X-A: a\rInjected: 1")),
        answered("part-head-nul", PART_HEAD, head_line("X-N: a\0b")),
        answered("part-head-name-off-token", PART_HEAD, head_line("X B: 2")),
        answered("part-head-line-with-no-colon", PART_HEAD, head_line("no colon here")),
        answered("part-head-leading-continuation", PART_HEAD, mixed(&format!("--b\r\n X-A: 1\r\n{part}\r\n--b--\r\n"))),
        // RFC 5621 §4.2, §6.1: nesting and alternatives.
        offers("nested-alternative", mixed(&format!("--b\r\nContent-Type: multipart/alternative;boundary=c\r\n\r\n--c\r\nContent-Type: text/plain\r\n\r\nhi\r\n--c\r\n{part}\r\n--c--\r\n\r\n--b--\r\n"))),
        offers("last-of-an-alternative", alternative(&format!("--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n\r\n--b\r\n{part}\r\n--b--\r\n"))),
        offers("nesting-at-the-depth-cap", nested(4)),
        answered("nesting-past-the-depth-cap", "nest past", nested(5)),
        answered("nested-boundary-off-form", BOUNDARY_FORM, mixed(&format!("--b\r\nContent-Type: multipart/mixed;boundary=\"c \"\r\n\r\n--c \r\n{part}\r\n--c --\r\n\r\n--b--\r\n"))),
        answered("nested-line-starting-with-the-delimiter", NO_DELIMITER, nested_under_c(&format!("--c\r\n{part}--cc\r\n\r\n--c--\r\n"))),
        answered("nested-with-no-close", "no close delimiter", nested_under_c(&format!("--c\r\n{part}"))),
        // RFC 5621 §8.2: a description's disposition.
        offers_nothing("bare-early-session", invite("application/sdp", &["Content-Disposition: early-session"], SDP)),
        answered_415_disposition("bare-render", invite("application/sdp", &["Content-Disposition: render"], SDP)),
        offers_nothing("early-session-part", mixed(&format!("--b\r\nContent-Disposition: early-session\r\n{part}\r\n--b--\r\n"))),
        offers("session-after-an-early-session-part", mixed(&format!("--b\r\nContent-Disposition: early-session\r\nContent-Type: application/sdp\r\n\r\n{other_sdp}\r\n--b\r\n{part}\r\n--b--\r\n"))),
        offers("session-on-a-bare-description", invite("application/sdp", &["Content-Disposition: session;handling=required"], SDP)),
        answered("part-content-type-twice", TWICE, head_line("Content-Type: text/plain")),
        answered("part-content-type-twice-sdp-first", TWICE, mixed(&format!("--b\r\nContent-Type: application/sdp\r\nContent-Type: text/plain\r\n\r\n{SDP}\r\n--b--\r\n"))),
        answered("part-disposition-twice", TWICE, mixed(&format!("--b\r\nContent-Disposition: session\r\nContent-Disposition: render\r\n{part}\r\n--b--\r\n"))),
        answered("part-transfer-encoding-twice", TWICE, mixed(&format!("--b\r\nContent-Transfer-Encoding: binary\r\nContent-Transfer-Encoding: 8bit\r\n{part}\r\n--b--\r\n"))),
        offers("sdp-part-binary", sdp_coded("binary")),
        offers("sdp-part-8bit", sdp_coded("8bit")),
        answered("sdp-part-base64", "not an identity encoding", sdp_coded("base64")),
        answered("sdp-part-quoted-printable", "not an identity encoding", sdp_coded("quoted-printable")),
        offers("sdp-body-binary", invite("application/sdp", &["Content-Transfer-Encoding: binary"], SDP)),
        offers("sdp-body-8bit", invite("application/sdp", &["Content-Transfer-Encoding: 8bit"], SDP)),
        answered("sdp-body-base64", "not an identity encoding", invite("application/sdp", &["Content-Transfer-Encoding: base64"], SDP)),
        answered("sdp-body-quoted-printable", "not an identity encoding", invite("application/sdp", &["Content-Transfer-Encoding: quoted-printable"], SDP)),
        answered("multipart-body-base64", "not 7bit, 8bit or binary", invite("multipart/mixed;boundary=b", &["Content-Transfer-Encoding: base64"], format!("--b\r\n{}\r\n--b--\r\n", sdp_part()))),
        answered("multipart-part-base64", "not 7bit, 8bit or binary", mixed(&format!("--b\r\nContent-Type: multipart/mixed;boundary=c\r\nContent-Transfer-Encoding: base64\r\n\r\n--c\r\n{part}\r\n--c--\r\n\r\n--b--\r\n"))),
        answered_415("sdp-body-content-encoding-gzip", invite("application/sdp", &["Content-Encoding: gzip"], SDP)),
        answered_415("sdp-body-compact-content-encoding", invite("application/sdp", &["e: identity, gzip"], SDP)),
        answered_415("sdp-part-content-encoding-gzip", head_line("Content-Encoding: gzip")),
        offers("sdp-body-identity-encoding", invite("application/sdp", &["Content-Encoding: identity"], SDP)),
        answered_415("nested-multipart-content-encoding-gzip", mixed(&format!("--b\r\nContent-Type: multipart/mixed;boundary=c\r\nContent-Encoding: gzip\r\n\r\n--c\r\n{part}\r\n--c--\r\n\r\n--b--\r\n"))),
        answered_415("optional-session-part-content-encoding-gzip", head_line("Content-Disposition: session;handling=optional\r\nContent-Encoding: gzip")),
        offers("coded-optional-render-part", mixed(&format!("--b\r\n{part}\r\n--b\r\nContent-Type: application/sdp\r\nContent-Disposition: render;handling=optional\r\nContent-Encoding: gzip\r\n\r\nzz\r\n--b--\r\n"))),
        offers("coded-early-session-part", mixed(&format!("--b\r\nContent-Disposition: early-session\r\nContent-Transfer-Encoding: base64\r\nContent-Type: application/sdp\r\n\r\ndj0w\r\n--b\r\n{part}\r\n--b--\r\n"))),
        offers("coded-opaque-part", mixed(&format!("--b\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Transfer-Encoding: base64\r\n\r\naGk=\r\n--b\r\n{part}\r\n--b--\r\n"))),
        answered_415_disposition("coded-bare-render", invite("application/sdp", &["Content-Disposition: render", "Content-Encoding: gzip"], SDP)),
        // RFC 3261 §20.15, RFC 2046 §5.1.1: ingress refuses what no reader frames.
        answered("no-content-type", "no Content-Type", Template::request("INVITE").body(SDP)),
        answered("content-type-with-no-subtype", HEADER_READ, invite("application", &[], SDP)),
        answered("multipart-no-boundary", "states no boundary", invite("multipart/mixed", &[], format!("--b\r\n{part}\r\n--b--\r\n"))),
        answered("multipart-param-with-an-open-quote", HEADER_READ, invite("multipart/mixed;boundary=b;x=\"open", &[], format!("--b\r\n{part}\r\n--b\r\nContent-Type: application/pidf+xml\r\n\r\n<presence/>\r\n--b--\r\n"))),
        answered("multipart-boundary-with-no-value", HEADER_READ, invite("multipart/mixed;boundary", &[], format!("--b\r\n{part}\r\n--b--\r\n"))),
        answered("multipart-boundary-of-80-bytes", BOUNDARY_FORM, invite(&format!("multipart/mixed;boundary={long}"), &[], format!("--{long}\r\n{part}\r\n--{long}--\r\n"))),
        answered("multipart-boundary-ending-in-a-space", BOUNDARY_FORM, invite("multipart/mixed;boundary=\"b \"", &[], format!("--b \r\n{part}\r\n--b --\r\n"))),
        answered("multipart-empty-boundary", BOUNDARY_FORM, invite("multipart/mixed;boundary=\"\"", &[], format!("--\r\n{part}\r\n----\r\n"))),
        answered("multipart-boundary-with-a-comma", HEADER_READ, invite("multipart/mixed;boundary=a,b", &[], format!("--a,b\r\n{part}\r\n--a,b--\r\n"))),
        answered("multipart-two-boundaries", HEADER_READ, invite("multipart/mixed;boundary=a;boundary=b", &[], format!("--a\r\n{part}\r\n--a--\r\n"))),
        // RFC 3261 §20.11: the disposition decides whether a body is a session's.
        Row::new("body/unreadable-disposition".to_string(), refused(&invite("application/sdp", &["Content-Disposition: session;;"], SDP).bytes(), true, Some("content-disposition"))),
        Row::new("body/empty-disposition".to_string(), refused(&invite("application/sdp", &["Content-Disposition:"], SDP).bytes(), true, Some("content-disposition"))),
        answered("multipart-unquoted-non-token-boundary", HEADER_READ, invite("multipart/mixed;boundary=----=_Part_1", &[], format!("------=_Part_1\r\n{part}\r\n------=_Part_1--\r\n"))),
    ]
}

/// The one part of `body` under boundary `b`, as `decompose` reads it.
fn the_part(body: &str) -> Result<LocatedPart, String> {
    let parts = decompose_multipart(body.as_bytes(), "b").expect("the body reads");
    let mut parts = parts.into_iter();
    parts.next().ok_or("no part".to_string())
}

fn part_content(body: &str, content: &str) -> Result<(), String> {
    let part = the_part(body)?;
    let found = &body.as_bytes()[part.offset..part.offset + part.len];
    let found = String::from_utf8_lossy(found).into_owned();
    (found == content).then_some(()).ok_or(format!("content {found:?}"))
}

fn part_type(body: &str, content_type: &str) -> Result<(), String> {
    let part = the_part(body)?;
    (part.content_type() == content_type)
        .then_some(())
        .ok_or(format!("type {:?}", part.content_type()))
}

/// A line of the description holding the delimiter's text ends no part.
fn inside_a_line() -> Result<(), String> {
    let description = format!("{SDP}a=x:prefix--b-suffix\r\n");
    let body = format!("--b\r\nContent-Type: application/sdp\r\n\r\n{description}\r\n--b--\r\n");
    match sdp_of(&mixed(&body).bytes())? {
        Some(found) if found == description.as_bytes() => Ok(()),
        other => Err(format!("read {:?}", other.map(|f| String::from_utf8_lossy(&f).into_owned()))),
    }
}

/// A description under `depth` nested multiparts.
fn nested(depth: usize) -> Template {
    let mut inner = sdp_part();
    for level in (0..depth).rev() {
        let boundary = format!("b{level}");
        inner = format!(
            "Content-Type: multipart/mixed;boundary={boundary}\r\n\r\n\
             --{boundary}\r\n{inner}\r\n--{boundary}--\r\n"
        );
    }
    let (head, body) = inner.split_once("\r\n\r\n").expect("a head and a body");
    let content_type = head.trim_start_matches("Content-Type: ").to_string();
    invite(&content_type, &[], body)
}

/// `body` with `from` written as `to`.
fn edited(from: &str, to: &str) -> String {
    SDP.replace(from, to)
}

fn verdict(row: &str, holds: bool, what: &str) -> Row {
    let outcome = if holds { Ok(()) } else { Err(what.to_string()) };
    Row::new(format!("sdp/{row}"), outcome)
}

fn description_rows() -> Vec<Row> {
    let session_direction = SDP.replace("t=0 0\r\n", "t=0 0\r\na=sendonly\r\n");
    let direction = parse_sdp_body(session_direction.as_bytes())
        .and_then(|doc| doc.media.first().map(|m| extract_direction(&doc, m)));
    let moved = edited("c=IN IP4 192.0.2.10", "c=IN IP4 192.0.2.99");
    let media_level = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\n\
                       m=audio 49170 RTP/AVP 0\r\nc=IN IP4 192.0.2.10\r\n";
    let port_count = edited("m=audio 49170 RTP/AVP 0", "m=video 49170/2 RTP/AVP 31");
    let ptime = format!("{SDP}a=ptime:2.5\r\n");
    let late_origin = format!("{SDP}o=- 2 2 IN IP4 192.0.2.10\r\n");
    let long_origin = edited("o=- 1 1 IN IP4 192.0.2.10", "o=Sip Express 11 22 IN IP4 192.0.2.10");
    let version = edited("v=0", "v=01");
    let origin_after_media = "v=0\r\ns=-\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n\
                              o=- 1 1 IN IP4 192.0.2.10\r\n";
    let latin1 = edited("s=-", "s=caf\u{e9}").replace('\u{e9}', "\u{0}");
    let latin1: Vec<u8> = latin1.bytes().map(|b| if b == 0 { 0xe9 } else { b }).collect();
    vec![
        // RFC 8866 §5.14, §6: values the audit's reader takes.
        verdict(
            "8866-5.14-media-port-count",
            validate_offer_answer_body(port_count.as_bytes()).is_ok(),
            "port/number refused",
        ),
        verdict(
            "8866-6-ptime-decimal",
            validate_offer_answer_body(ptime.as_bytes()).is_ok(),
            "a decimal ptime refused",
        ),
        verdict(
            "8866-5-origin-after-media-refused",
            validate_offer_answer_body(late_origin.as_bytes()).is_err(),
            "an o= after m= passes",
        ),
        verdict(
            "8866-5-session-direction-inherited",
            direction == Some(SdpDirection::SendOnly),
            "the media reads no session direction",
        ),
        // RFC 8866 §5: session-level values are the default of each media.
        verdict(
            "8866-5-session-address-moved",
            !sdp_media_equivalent(SDP.as_bytes(), moved.as_bytes()),
            "a moved session-level address reads as equal",
        ),
        verdict(
            "8866-5-address-at-either-level",
            sdp_media_equivalent(SDP.as_bytes(), media_level.as_bytes()),
            "one address at two levels reads as different",
        ),
        // RFC 8866 §5.2, §5.1: an origin has six fields, the version is 0.
        verdict(
            "8866-5.2-origin-of-seven-fields",
            parse_origin(long_origin.as_bytes()).is_none(),
            "seven fields read",
        ),
        verdict(
            "8866-5.1-version-with-a-leading-zero",
            parse_origin(version.as_bytes()).is_none(),
            "v=01 reads",
        ),
        verdict(
            "8866-5-origin-only-before-media",
            parse_origin(origin_after_media.as_bytes()).is_none(),
            "an o= after m= reads",
        ),
        // RFC 8866 §5.3: a session name is octets, and a restatement keeps them.
        verdict(
            "8866-5.3-rewrite-keeps-non-utf8",
            stamp_session(&latin1, 7).is_none_or(|stamped| stamped.contains(&0xe9)),
            "a byte became U+FFFD",
        ),
        // A statement the wire would refuse does not leave.
        verdict(
            "stated-value-ingress-refuses",
            write_check::header_line("Expires", "soon").is_err(),
            "write_check passes it",
        ),
    ]
}

#[test]
fn every_body_reads_as_its_rfc_says() {
    settle("body", &body_rows());
    settle("body", &disposition_rows());
}

#[test]
fn every_description_reads_as_its_rfc_says() {
    settle("sdp", &description_rows());
}
