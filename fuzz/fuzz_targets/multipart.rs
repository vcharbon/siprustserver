//! A multipart body a peer sends (RFC 2046 §5.1): its parts read under the
//! input's boundary, read off its Content-Type, and composed again. A body
//! the reader accepts closes: its last part ends at the CRLF of a close
//! delimiter line. Up to that close every line starting with the delimiter
//! follows a CRLF (or opens the body) and is a delimiter line, one per part,
//! each part starting after its own and ending at the CRLF of the next. A
//! boundary off RFC 2046 §5.1.1's form frames nothing, both readers agree on
//! what reads, and the parts composed under a boundary of their own read
//! back as themselves.

#![no_main]

use fuzz_lanes::input::multipart_case;
use fuzz_lanes::on_lane_stack;
use libfuzzer_sys::fuzz_target;
use sip_message::multipart::Boundary;
use sip_message::{compose_multipart, decompose_multipart, entity_parts};

fuzz_target!(|data: &[u8]| {
    let data = data.to_vec();
    on_lane_stack(move || {
        let (boundary, body) = multipart_case(&data);
        let boundary = String::from_utf8_lossy(boundary);
        let located = decompose_multipart(body, &boundary).unwrap_or_default();
        if Boundary::parse(&boundary).is_err() {
            assert!(located.is_empty(), "a boundary off RFC 2046 §5.1.1's form frames nothing");
            return;
        }
        let content_type = format!("multipart/mixed;boundary=\"{boundary}\"");
        let parts = entity_parts(Some(&content_type), &[], body);
        assert_eq!(parts.len(), located.len(), "both readers read the same parts");
        if located.is_empty() {
            return;
        }
        let spans: Vec<(usize, usize)> = located.iter().map(|p| (p.offset, p.len)).collect();
        framed(body, &[b"--", boundary.as_bytes()].concat(), &spans);
        let Ok(composed) = compose_multipart("multipart/mixed", &parts) else { return };
        let again = entity_parts(Some(&composed.content_type), &[], &composed.body);
        assert_eq!(again, parts, "composed under {:?}, the parts read back", composed.content_type);
    });
});

/// What a line starting with `--boundary` is: a delimiter line whose line
/// ends at the returned offset, the close delimiter line, or neither.
#[derive(Debug, PartialEq)]
enum Line {
    Open(usize),
    Close,
    None,
}

/// The line at `at` of `body`, which starts with `dash` (`--boundary`).
fn line_at(body: &[u8], at: usize, dash: &[u8]) -> Line {
    let after_dash = at + dash.len();
    let (closes, rest) = match body[after_dash..].strip_prefix(b"--") {
        Some(rest) => (true, rest),
        None => (false, &body[after_dash..]),
    };
    let padding = rest.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
    match (&rest[padding..], closes) {
        ([], true) | ([b'\r', b'\n', ..], true) => Line::Close,
        ([b'\r', b'\n', ..], false) => Line::Open(after_dash + padding + 2),
        _ => Line::None,
    }
}

/// The framing the accepted parts `spans` (offset, length) of `body` hold
/// under `dash` (`--boundary`), up to the close that ends the last part.
fn framed(body: &[u8], dash: &[u8], spans: &[(usize, usize)]) {
    let &(last_offset, last_len) = spans.last().expect("an accepted body has a part");
    let close_at = last_offset + last_len + 2;
    assert!(close_at <= body.len(), "the last part ends inside the body");
    assert_eq!(&body[close_at - 2..close_at], b"\r\n", "the last part ends at a CRLF");
    assert!(body[close_at..].starts_with(dash), "a delimiter line follows the last part");
    assert_eq!(line_at(body, close_at, dash), Line::Close, "the last part ends at the close");
    let line_starts = (0..close_at).filter(|&at| at == 0 || matches!(body[at - 1], b'\r' | b'\n'));
    let mut delimiters = Vec::new();
    for at in line_starts.filter(|&at| body[at..].starts_with(dash)) {
        assert!(at == 0 || body[..at].ends_with(b"\r\n"), "a delimiter after a bare line break");
        match line_at(body, at, dash) {
            Line::Open(next) => delimiters.push((at, next)),
            Line::Close => panic!("a close delimiter at {at} before the close"),
            Line::None => panic!("the line at {at} starts with the delimiter and is none"),
        }
    }
    assert_eq!(delimiters.len(), spans.len(), "one delimiter line per part");
    let ends = delimiters.iter().skip(1).map(|&(at, _)| at).chain([close_at]);
    for ((&(_, next), &(offset, len)), ended_by) in delimiters.iter().zip(spans).zip(ends) {
        assert!(next <= offset, "a part starts after its delimiter line");
        assert_eq!(offset + len + 2, ended_by, "a part ends at the CRLF of the next delimiter");
    }
}
