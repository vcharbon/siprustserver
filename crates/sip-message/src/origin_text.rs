//! A description's session-level `o=` line read as text, whatever its fields
//! say (RFC 4566 §5.2): a line no reader of [`crate::parse_origin`] accepts
//! (a version past 64 bits, a field too many) is still the line a stack that
//! owns the origin replaces. Every byte outside the line's value leaves as
//! written.
//!
//! Pure and deterministic: no clocks, no randomness, no I/O.

use std::ops::Range;

/// The byte range of the value of `sdp`'s session-level `o=` line: after
/// `o=`, before its line end. `None` where `sdp` does not begin with `v=0`, or
/// states no `o=` line before its first `m=`.
fn origin_value(sdp: &[u8]) -> Option<Range<usize>> {
    let mut lines = lines_at(sdp);
    if lines.next().map(|(_, l)| l) != Some(&b"v=0"[..]) {
        return None;
    }
    let (start, line) =
        lines.take_while(|(_, l)| !l.starts_with(b"m=")).find(|(_, l)| l.starts_with(b"o="))?;
    Some(start.checked_add(2)?..start.checked_add(line.len())?)
}

/// Every line of `sdp`: its byte offset and its text without its line end.
fn lines_at(sdp: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    sdp.split(|&b| b == b'\n').scan(0usize, |at, line| {
        let start = *at;
        *at = at.saturating_add(line.len()).saturating_add(1);
        Some((start, line.strip_suffix(b"\r").unwrap_or(line)))
    })
}

/// `sdp`'s lines but its session-level `o=` line, joined by `\n`, each read
/// as [`crate::parse_origin`] reads it (each byte that is no UTF-8 as its
/// stand-in, [`crate::sdp_octets`]): what two descriptions that differ in
/// their `o=` line alone share, and nothing two descriptions one octet apart
/// share. `None` where `sdp` has no such line.
pub fn apart_from_origin(sdp: &[u8]) -> Option<String> {
    let line_start = origin_value(sdp)?.start.checked_sub(2)?;
    let lines = lines_at(sdp)
        .filter(|(start, _)| *start != line_start)
        .map(|(_, l)| {
            crate::sdp_octets::decode(l).unwrap_or_else(|| String::from_utf8_lossy(l).into_owned())
        })
        .collect::<Vec<_>>();
    Some(lines.join("\n"))
}

/// `sdp` with `origin` as the value of its session-level `o=` line, read as
/// text whatever it says; every other byte as written. `None` where `sdp` has
/// no such line, or where `origin` holds a line break.
pub fn under_origin_as_text(sdp: &[u8], origin: &str) -> Option<Vec<u8>> {
    if origin.bytes().any(|b| b == b'\r' || b == b'\n') {
        return None;
    }
    let value = origin_value(sdp)?;
    let mut out = Vec::with_capacity(sdp.len().saturating_sub(value.len()) + origin.len());
    out.extend_from_slice(sdp.get(..value.start)?);
    out.extend_from_slice(origin.as_bytes());
    out.extend_from_slice(sdp.get(value.end..)?);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNREADABLE: &[u8] = b"v=0\r\no=alice 2890844526 99999999999999999999 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49172 RTP/AVP 0\r\n";

    /// A version past 64 bits is still an `o=` line: it is replaced, every
    /// other byte as written.
    #[test]
    fn an_origin_no_reader_accepts_is_replaced_as_text() {
        assert!(crate::parse_origin(UNREADABLE).is_none());
        let owned = under_origin_as_text(UNREADABLE, "- 7 2 IN IP4 203.0.113.1").unwrap();
        let expected = b"v=0\r\no=- 7 2 IN IP4 203.0.113.1\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 49172 RTP/AVP 0\r\n";
        assert_eq!(owned, expected.to_vec());
    }

    /// Two descriptions that differ in their `o=` line alone share what
    /// lies apart from it; another line makes it differ.
    #[test]
    fn what_lies_apart_from_the_origin_ignores_the_origin_alone() {
        let readable = under_origin_as_text(UNREADABLE, "alice 1 1 IN IP4 192.0.2.10").unwrap();
        assert_eq!(apart_from_origin(UNREADABLE), apart_from_origin(&readable));
        let moved = under_origin_as_text(&readable, "x").unwrap();
        assert_eq!(apart_from_origin(&moved), apart_from_origin(&readable));
        let other = [&readable[..], b"a=sendonly\r\n"].concat();
        assert_ne!(apart_from_origin(&other), apart_from_origin(&readable));
    }

    /// Two descriptions one octet apart, each octet no UTF-8, differ apart
    /// from their origin, as [`crate::parse_origin`] reads them.
    #[test]
    fn two_octets_that_are_no_utf8_tell_two_descriptions_apart() {
        let e9 = b"v=0\r\no=a 1 1 IN IP4 x\r\ns=\xe9\r\nm=audio 1 RTP/AVP 0\r\n";
        let e8 = b"v=0\r\no=a 1 1 IN IP4 x\r\ns=\xe8\r\nm=audio 1 RTP/AVP 0\r\n";
        assert_ne!(apart_from_origin(e9), apart_from_origin(e8));
        let parsed = |sdp: &[u8]| crate::parse_origin(sdp).map(|o| o.body_excluding_origin);
        assert_eq!(apart_from_origin(e9), parsed(e9));
    }

    /// No `v=0` first, an `o=` line only in a media section, or a line break
    /// in the inserted value: nothing to replace.
    #[test]
    fn a_body_with_no_session_origin_is_left_alone() {
        assert_eq!(under_origin_as_text(b"o=a 1 1 IN IP4 x\r\n", "- 1 1 IN IP4 y"), None);
        assert_eq!(under_origin_as_text(b"v=0\r\nm=audio 0 RTP/AVP 0\r\no=a\r\n", "b"), None);
        assert_eq!(under_origin_as_text(UNREADABLE, "a\r\nc=IN IP4 0.0.0.0"), None);
        assert_eq!(apart_from_origin(b"v=0\r\ns=-\r\n"), None);
    }
}
