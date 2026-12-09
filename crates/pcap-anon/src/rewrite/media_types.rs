//! Where the media types of a datagram stand: the `type/subtype` of the
//! message's `Content-Type` (compact `c` included) and of every body part's,
//! parameters left out. A media type is registered vocabulary (RFC 6838):
//! the rewrite never reaches it, whatever a name sharing its words maps to.

use std::ops::Range;

use sip_message::sniff::header_row_spans;

/// Every media type span of `raw`, in wire order.
pub fn media_types(raw: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    for row in header_row_spans(raw, "Content-Type") {
        if let Some(colon) = raw[row.clone()].iter().position(|b| *b == b':') {
            out.push(lead(raw, row.start + colon + 1..row.end));
        }
    }
    for part in crate::identities::body_parts(raw) {
        let types =
            part.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("Content-Type"));
        out.extend(types.map(|(_, value)| lead(raw, value.clone())));
    }
    out
}

/// The leading value of the field value at `value` of `raw`.
fn lead(raw: &[u8], value: Range<usize>) -> Range<usize> {
    let lead = super::params::spanned(&raw[value.clone()]).lead;
    value.start + lead.start..value.start + lead.end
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
             c: multipart/mixed;boundary=b\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let spans: Vec<&str> = media_types(raw.as_bytes()).into_iter().map(|r| &raw[r]).collect();
        assert_eq!(spans, ["multipart/mixed", "application/EmergencyCallData.eCall.MSD"]);
    }
}
