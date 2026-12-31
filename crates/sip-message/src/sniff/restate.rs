//! One message's lines written over: the rows of a header, or the start line,
//! replaced in the bytes, every other byte kept.

use super::{head_end, header_row_spans};

/// `raw` with every row of header `name` (either spelling, RFC 3261 §7.3.3)
/// taken out and `rows` standing where the first one was; where `raw` holds
/// none, `rows` end its header block. Each row is written with its CRLF.
pub fn with_rows(raw: &[u8], name: &str, rows: &[String]) -> Vec<u8> {
    let spans = header_row_spans(raw, name);
    let at = spans.first().map_or_else(|| block_end(raw), |span| span.start);
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(raw.get(..at).unwrap_or_default());
    for row in rows {
        out.extend_from_slice(row.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    let mut kept = at;
    for span in &spans {
        out.extend_from_slice(raw.get(kept..span.start).unwrap_or_default());
        kept = span.end;
    }
    out.extend_from_slice(raw.get(kept..).unwrap_or_default());
    out
}

/// `raw` with `line` in place of its start line.
pub fn with_start_line(raw: &[u8], line: &str) -> Vec<u8> {
    let end = raw.iter().position(|&b| b == b'\r' || b == b'\n').unwrap_or(raw.len());
    let mut out = line.as_bytes().to_vec();
    out.extend_from_slice(raw.get(end..).unwrap_or_default());
    out
}

/// Where the empty line that ends the header block starts, the end of `raw`
/// where it has none.
fn block_end(raw: &[u8]) -> usize {
    let Some(end) = head_end(raw) else { return raw.len() };
    let head = raw.get(..end).unwrap_or_default();
    let head = head.strip_suffix(b"\n").unwrap_or(head);
    head.strip_suffix(b"\r").unwrap_or(head).len()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &[u8] = b"OPTIONS sip:a@192.0.2.1 SIP/2.0\r\nv: SIP/2.0/UDP 192.0.2.2;branch=z9hG4bK1\r\n\
        Call-ID: c\r\nVia: SIP/2.0/UDP 192.0.2.3\r\n ;branch=z9hG4bK2\r\nContent-Length: 2\r\n\r\nv: ";

    fn text(raw: Vec<u8>) -> String {
        String::from_utf8(raw).expect("text")
    }

    #[test]
    fn every_row_of_the_name_goes_and_the_stated_ones_stand_where_the_first_was() {
        assert_eq!(
            text(with_rows(RAW, "Via", &["Via: x".into(), "V: y".into()])),
            "OPTIONS sip:a@192.0.2.1 SIP/2.0\r\nVia: x\r\nV: y\r\nCall-ID: c\r\n\
             Content-Length: 2\r\n\r\nv: "
        );
        assert_eq!(
            text(with_rows(RAW, "via", &[])),
            "OPTIONS sip:a@192.0.2.1 SIP/2.0\r\nCall-ID: c\r\nContent-Length: 2\r\n\r\nv: "
        );
    }

    #[test]
    fn a_row_the_message_has_none_of_ends_the_header_block() {
        let out = text(with_rows(RAW, "Route", &["Route: <sip:192.0.2.9;lr>".into()]));
        assert!(
            out.ends_with("Content-Length: 2\r\nRoute: <sip:192.0.2.9;lr>\r\n\r\nv: "),
            "{out:?}"
        );
    }

    #[test]
    fn the_start_line_is_replaced_alone() {
        let out = with_start_line(RAW, "OPTIONS nowhere SIP/3.0");
        assert!(out.starts_with(b"OPTIONS nowhere SIP/3.0\r\nv: SIP/2.0/UDP"));
        assert_eq!(
            out.len(),
            RAW.len() - "sip:a@192.0.2.1 SIP/2.0".len() + "nowhere SIP/3.0".len()
        );
    }
}
