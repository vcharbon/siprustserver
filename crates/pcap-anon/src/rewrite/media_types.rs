//! Where the media types of a datagram stand: the `type/subtype` of the
//! message's `Content-Type` (compact `c` included) and of every body part's,
//! and the values of their `charset`, `type`, `version` and `base` (RFC 3204)
//! parameters, which name registered vocabulary too (RFC 6838): the rewrite
//! never reaches them, whatever a name sharing their words maps to. A
//! `boundary` is the body's framing, rewritten alike in its delimiter lines,
//! and a `start` is a message id ([`super::message_ids`]).

use std::ops::Range;

use sip_message::sniff::header_row_spans;

/// The media type parameters that name vocabulary.
const VOCABULARY_PARAMS: &[&str] = &["charset", "type", "version", "base"];

/// Every span of `raw` no pass but the message-id pass reaches: its protocol
/// text ([`super::protocol_spans`], under the control types of `types`), its
/// media types, and the left side of every message id, which the message-id
/// pass alone maps; in order, none overlapping.
pub fn untouched(raw: &[u8], types: &crate::identities::BodyTypes) -> Vec<Range<usize>> {
    let mut out = super::protocol_spans::protocol_spans(raw, types);
    out.extend(media_types(raw));
    out.extend(super::message_ids::sites(raw).into_iter().map(|site| site.left));
    out.sort_by_key(|r| r.start);
    out.dedup_by(|later, earlier| later.start < earlier.end);
    out
}

/// Every media type span of `raw`, in wire order.
pub fn media_types(raw: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    for row in header_row_spans(raw, "Content-Type") {
        if let Some(colon) = raw[row.clone()].iter().position(|b| *b == b':') {
            out.extend(vocabulary(raw, row.start + colon + 1..row.end));
        }
    }
    for part in crate::identities::body_parts(raw) {
        let types =
            part.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("Content-Type"));
        for (_, value) in types {
            out.extend(vocabulary(raw, value.clone()));
        }
    }
    out
}

/// The media type and vocabulary parameter values of the Content-Type value
/// at `value` of `raw`.
fn vocabulary(raw: &[u8], value: Range<usize>) -> Vec<Range<usize>> {
    let text = &raw[value.clone()];
    let read = super::params::spanned(text);
    let at = |r: Range<usize>| value.start + r.start..value.start + r.end;
    let params = VOCABULARY_PARAMS.iter().filter_map(|p| read.value_of(text, p));
    std::iter::once(read.lead.clone()).chain(params).map(at).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_and_every_part_state_their_media_type() {
        let body =
            "--b\r\nContent-Type: application/EmergencyCallData.eCall.MSD\r\n\r\nx\r\n--b--\r\n";
        let raw = format!(
            "INFO sip:fakey@192.0.2.10 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKf1\r\n\
             From: <sip:fakey@192.0.2.10>;tag=f1\r\nTo: <sip:testo@192.0.2.20>;tag=f2\r\n\
             Call-ID: f1@192.0.2.10\r\nCSeq: 2 INFO\r\nMax-Forwards: 70\r\n\
             c: multipart/related;type=\"application/pidf+xml\";boundary=b\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let spans: Vec<&str> = media_types(raw.as_bytes()).into_iter().map(|r| &raw[r]).collect();
        assert_eq!(
            spans,
            [
                "multipart/related",
                "\"application/pidf+xml\"",
                "application/EmergencyCallData.eCall.MSD"
            ]
        );
    }
}
