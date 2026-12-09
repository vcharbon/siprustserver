//! Body parts the anonymiser does not understand
//! ([`identities::bodies::understood`], under the network's body types; a
//! control type's part that is no XML document among them) are
//! redacted whole: in the part's content, and in the value of each of its
//! head fields but what a reader of the part decides on
//! ([`super::part_heads`]), every letter and every other byte becomes `x`
//! and every digit `0`. SP, HTAB, CR, LF and ASCII punctuation stay, but a
//! `-` that starts a line becomes `x`. The datagram keeps its length and
//! reads as it did under the strict multipart reading: a number stays a
//! number, a folded line a fold, and no line of a redacted part starts like
//! a delimiter. A nested multipart part is redacted part by part, its
//! delimiter lines kept. A multipart body's bytes outside its parts and its
//! delimiter lines (preamble, epilogue, a body its boundary frames nothing
//! of) are redacted the same way. In the message head and an understood
//! part, only a one-letter part field and the words a MIME version, a
//! language or a disposition does not register are ([`part_heads::PROJECTED`]).

use std::ops::Range;

use sip_message::sniff::header_row_spans;

use super::part_heads;
use crate::identities::{self, BodyTypes};

/// `raw` with every part of a media type the anonymiser does not understand
/// redacted, and every stretch of a multipart body outside its parts and its
/// delimiter lines ([`identities::outside_parts`]); how many stretches,
/// contents and outside stretches together, each counted once, holding more
/// than line breaks were.
pub(crate) fn redact_unknown(raw: &[u8], types: &BodyTypes) -> (Vec<u8>, usize) {
    let mut out = raw.to_vec();
    for name in part_heads::PROJECTED {
        for value in header_row_spans(raw, name).into_iter().filter_map(|row| row_value(raw, row)) {
            for span in part_heads::redacted(name, value, raw, true) {
                redact(&mut out[span]);
            }
        }
    }
    let mut stretches = identities::outside_parts(raw);
    for part in identities::body_parts(raw) {
        let understood = identities::bodies::understood(&part, raw, types);
        for (name, value) in &part.headers {
            for span in part_heads::redacted(name, value.clone(), raw, understood) {
                redact(&mut out[span]);
            }
        }
        if !understood {
            stretches.push(part.start..part.end);
        }
    }
    let stretches = merged(stretches);
    for span in &stretches {
        redact(&mut out[span.clone()]);
    }
    let redacted = stretches
        .iter()
        .filter(|span| raw[(*span).clone()].iter().any(|b| !matches!(b, b'\r' | b'\n')))
        .count();
    (out, redacted)
}

/// The value of the header row `row` of `raw`: after its `:`, its line
/// ending left out.
fn row_value(raw: &[u8], row: Range<usize>) -> Option<Range<usize>> {
    let colon = raw[row.clone()].iter().position(|b| *b == b':')?;
    let line = &raw[row.clone()];
    let end = row.start + line.len()
        - line.iter().rev().take_while(|b| matches!(b, b'\r' | b'\n')).count();
    Some(row.start + colon + 1..end)
}

/// `spans` in order, overlapping ones joined.
fn merged(mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    spans.sort_by_key(|span| span.start);
    let mut out: Vec<Range<usize>> = Vec::new();
    for span in spans {
        match out.last_mut() {
            Some(last) if span.start < last.end => last.end = last.end.max(span.end),
            _ => out.push(span),
        }
    }
    out
}

/// `bytes` redacted: a digit becomes `0`; SP, HTAB, CR, LF and ASCII
/// punctuation stay, but a `-` at the start of `bytes` or right after a CR
/// or LF; every other byte becomes `x`.
fn redact(bytes: &mut [u8]) {
    let mut line_start = true;
    for b in bytes {
        let kept = matches!(*b, b' ' | b'\t' | b'\r' | b'\n')
            || (b.is_ascii_punctuation() && !(line_start && *b == b'-'));
        line_start = matches!(*b, b'\r' | b'\n');
        if b.is_ascii_digit() {
            *b = b'0';
        } else if !kept {
            *b = b'x';
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identities::body_types::{BodyReading, BodyType};

    /// A MESSAGE whose multipart body carries SDP, a PIDF document and an
    /// order of the vendor type `application/vnd.example.order`.
    fn message() -> String {
        message_with(
            "--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n--b\r\n\
             Content-Type: application/pidf+xml\r\nContent-Location: <http://loc.b.zz/l>\r\n\r\n\
             <presence entity=\"pres:a@b.zz\"/>\r\n--b\r\n\
             Content-Type: application/vnd.example.order\r\n\r\norder 5550100\r\n--b--\r\n",
        )
    }

    /// A MESSAGE whose body, typed `multipart/mixed;boundary=b`, is `body`.
    fn message_with(body: &str) -> String {
        message_typed("multipart/mixed;boundary=b", body)
    }

    /// A MESSAGE whose body, typed `content_type`, is `body`.
    fn message_typed(content_type: &str, body: &str) -> String {
        format!(
            "MESSAGE sip:a@b SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1;branch=z9hG4bK1\r\nMax-Forwards: 70\r\n\
             From: <sip:a@b>;tag=1\r\nTo: <sip:a@b>\r\nCall-ID: c\r\nCSeq: 1 MESSAGE\r\n\
             Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    /// `raw` redacted as the network of no stated body type reads it, which
    /// must parse, as `raw` does, under the strict reading.
    fn redacted_parsing(raw: &str) -> (String, usize) {
        let reading = crate::testflow::reading();
        assert!(identities::parses(raw.as_bytes(), &reading), "the source parses: {raw}");
        let (out, redacted) = redact_unknown(raw.as_bytes(), &BodyTypes::default());
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.len(), raw.len());
        assert!(identities::parses(text.as_bytes(), &reading), "the redaction parses: {text}");
        (text, redacted)
    }

    /// A redacted head keeps what a reader of the part decides on: the
    /// length of the content, the codings, the MIME version, the language,
    /// the disposition's registered words, and the Content-ID for the
    /// passes to map; any other value is redacted, a folded line a fold.
    #[test]
    fn a_redacted_part_head_reads_as_it_did() {
        let raw = message_with(
            "--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n--b\r\n\
             Content-Type: application/vnd.example.order\r\nContent-Length: 13\r\n\
             Content-ID: <order1@b.zz>\r\nContent-Disposition: render;handling=optional;name=Zorblat\r\n\
             Content-Encoding: identity\r\nMIME-Version: 1.0\r\nContent-Language: fr\r\n\
             l: 5550100\r\nX-Note: Zorblat\r\n Wendeline\r\n\
             X-Link: <http://b.zz/%4A?q=1> \"a \\\"q\\\"\"\r\n\r\n\
             order 5550100\r\n--b--\r\n",
        );
        let (text, redacted) = redacted_parsing(&raw);
        assert_eq!(redacted, 1);
        for kept in [
            "Content-Length: 13\r\n",
            "Content-ID: <order1@b.zz>\r\n",
            "Content-Disposition: render;handling=optional;name=xxxxxxx\r\n",
            "Content-Encoding: identity\r\nMIME-Version: 1.0\r\nContent-Language: fr\r\n",
            "l: 0000000\r\n",
            "X-Note: xxxxxxx\r\n xxxxxxxxx\r\n",
            "X-Link: <xxxx://x.xx/%0x?x=0> \"x \\\"x\\\"\"\r\n",
            "\r\n\r\nxxxxx 0000000\r\n--b--",
        ] {
            assert!(text.contains(kept), "{kept:?} in {text}");
        }
    }

    /// A nested multipart part is redacted part by part: its delimiter lines,
    /// its type and its Content-ID stay, the parts not understood and its
    /// preamble and epilogue are redacted, and an understood part stays.
    #[test]
    fn a_nested_multipart_part_is_redacted_part_by_part() {
        let raw = message_with(
            "--b\r\nContent-Type: multipart/alternative;boundary=c\r\nContent-ID: <nest@b.zz>\r\n\r\n\
             Zorblat\r\n--c\r\nContent-Type: text/plain\r\n\r\nWendeline\r\n--c\r\n\
             Content-Type: application/sdp\r\n\r\nv=0\r\n--c--\r\nQuibble\r\n--b--\r\n",
        );
        let (text, redacted) = redacted_parsing(&raw);
        assert_eq!(redacted, 3, "the preamble, the text part and the epilogue");
        for kept in [
            "Content-Type: multipart/alternative;boundary=c\r\nContent-ID: <nest@b.zz>\r\n",
            "\r\n\r\nxxxxxxx\r\n--c\r\nContent-Type: text/plain\r\n\r\nxxxxxxxxx\r\n--c\r\n",
            "Content-Type: application/sdp\r\n\r\nv=0\r\n--c--\r\nxxxxxxx\r\n--b--",
        ] {
            assert!(text.contains(kept), "{kept:?} in {text}");
        }
    }

    /// A part stating a coding the anonymiser does not decode is not
    /// understood, whatever its type: a rendered description under gzip is
    /// redacted whole, its codings kept.
    #[test]
    fn a_coded_part_is_redacted_whole() {
        let raw = message_with(
            "--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n--b\r\n\
             Content-Type: application/sdp\r\nContent-Disposition: render;handling=optional\r\n\
             Content-Encoding: gzip\r\n\r\ns=Zorblat 5550100\r\n--b--\r\n",
        );
        let (text, redacted) = redacted_parsing(&raw);
        assert_eq!(redacted, 1);
        assert!(
            text.contains("Content-Encoding: gzip\r\n\r\nx=xxxxxxx 0000000\r\n--b--"),
            "{text}"
        );
    }

    /// A redacted line never starts like a delimiter, though the boundary is
    /// made of what a redaction writes.
    #[test]
    fn a_redacted_line_never_starts_like_a_delimiter() {
        let raw = message_typed(
            "multipart/mixed;boundary=x0",
            "--x0\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n--x0\r\n\
             Content-Type: text/plain\r\n\r\n--a1\r\n--b2--\r\n--x0--\r\n",
        );
        let (text, _) = redacted_parsing(&raw);
        assert!(text.contains("\r\n\r\nx-x0\r\nx-x0--\r\n--x0--"), "{text}");
        assert_eq!(identities::body_parts(text.as_bytes()).len(), 2, "{text}");
    }

    /// Each redacted stretch counts once, one a redaction leaves as it was
    /// included, one of line breaks alone not.
    #[test]
    fn each_redacted_stretch_counts_once() {
        let sdp = "--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n--b--";
        assert_eq!(redacted_parsing(&message_with(&format!("xxx\r\n{sdp}\r\n"))).1, 1);
        assert_eq!(redacted_parsing(&message_with(&format!("\r\n{sdp}\r\n"))).1, 0);
    }

    /// A one-letter field of an understood part is no compact form in a
    /// MIME head: its value is redacted, the part's content kept.
    #[test]
    fn a_one_letter_field_of_an_understood_part_is_redacted() {
        let raw = message_with(
            "--b\r\nContent-Type: application/sdp\r\ni: Zorblat 5550100\r\n\r\nv=0\r\n--b--\r\n",
        );
        let (text, redacted) = redacted_parsing(&raw);
        assert_eq!(redacted, 0);
        assert!(text.contains("i: xxxxxxx 0000000\r\n\r\nv=0\r\n"), "{text}");
    }

    #[test]
    fn a_part_not_understood_is_redacted_whole_and_an_understood_one_stays() {
        let raw = message();
        let (out, redacted) = redact_unknown(raw.as_bytes(), &BodyTypes::default());
        assert_eq!(redacted, 2);
        assert_eq!(out.len(), raw.len());
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("v=0")
                && !text.contains("presence")
                && !text.contains("loc.b")
                && !text.contains("order 5550100"),
            "{text}"
        );
        assert!(text.contains("Content-Type: application/pidf+xml"), "{text}");
        assert!(identities::parses(text.as_bytes(), &crate::testflow::reading()));
    }

    /// A multipart body that does not read (here no close delimiter, RFC 2046
    /// §5.1.1) is one part of its container type that no reader understands:
    /// redacted whole, SDP included, and counted once.
    #[test]
    fn a_multipart_body_that_does_not_read_is_redacted_whole_once() {
        let raw = message_with(
            "--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\ns=Zorblat\r\n--b\r\n\
             Content-Type: text/plain\r\n\r\nWendeline\r\n",
        );
        let parts = identities::body_parts(raw.as_bytes());
        assert_eq!(parts.len(), 1, "{parts:?}");
        assert_eq!(parts[0].media_type, "multipart/mixed");
        let (out, redacted) = redact_unknown(raw.as_bytes(), &BodyTypes::default());
        assert_eq!(redacted, 1);
        let text = String::from_utf8(out).unwrap();
        let body = &text[text.find("\r\n\r\n").unwrap() + 4..];
        assert!(
            body.bytes().all(|b| !b.is_ascii_alphanumeric() || b == b'x' || b == b'0'),
            "{text}"
        );
    }

    /// A body type the network states is read, not redacted.
    #[test]
    fn a_part_of_a_stated_body_type_stays() {
        let types = BodyTypes::new(vec![BodyType::of(
            "application/vnd.example.order",
            BodyReading::DigitRuns,
        )])
        .expect("a bare media type");
        let (out, redacted) = redact_unknown(message().as_bytes(), &types);
        assert_eq!(redacted, 1);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("order 5550100") && !text.contains("presence"), "{text}");
    }
}
