//! A description's session-level `o=` line read as text, whatever its fields
//! say (RFC 4566 §5.2): a line no reader of [`crate::parse_origin`] accepts
//! (a version past 64 bits, a field too many) is still the line a stack that
//! owns the origin replaces. A description states one such line (RFC 4566
//! §5): a later one is no origin of the description, and a stack that owns
//! the origin removes it. A session-level line is one before the first `m=`
//! of a description whose first line is `v=0`, lines ending in LF or CRLF.
//! Every byte outside those lines leaves as written.
//!
//! Pure and deterministic: no clocks, no randomness, no I/O.

/// A line of a description.
struct Line<'a> {
    /// The offset of its first byte.
    start: usize,
    /// The offset of the next line's first byte, its line end between.
    next: usize,
    /// Its text without its line end.
    text: &'a [u8],
    /// Whether it is a session-level `o=` line.
    origin: bool,
}

/// Every line of `sdp`, in order, covering every byte; empty where `sdp`'s
/// first line is not `v=0`.
fn lines_of(sdp: &[u8]) -> Vec<Line<'_>> {
    let len = sdp.len();
    let mut session = true;
    let lines: Vec<Line<'_>> = sdp
        .split(|&b| b == b'\n')
        .scan(0usize, |at, raw| {
            let start = *at;
            *at = at.saturating_add(raw.len()).saturating_add(1);
            let text = raw.strip_suffix(b"\r").unwrap_or(raw);
            session = session && !text.starts_with(b"m=");
            let origin = session && text.starts_with(b"o=");
            Some(Line { start, next: (*at).min(len), text, origin })
        })
        .collect();
    match lines.first() {
        Some(first) if first.text == b"v=0" => lines,
        _ => Vec::new(),
    }
}

/// `line` read as [`crate::parse_origin`] reads it: each byte that is no
/// UTF-8 as its stand-in ([`crate::sdp_octets`]), else as lossy UTF-8.
fn read(line: &[u8]) -> String {
    crate::sdp_octets::decode(line).unwrap_or_else(|| String::from_utf8_lossy(line).into_owned())
}

/// `sdp`'s lines but its session-level `o=` lines, joined by `\n`, each read
/// as [`crate::parse_origin`] reads it: what two descriptions that differ in
/// those lines alone share, and nothing two descriptions one octet apart
/// share. `None` where `sdp` has no such line.
pub fn apart_from_origin(sdp: &[u8]) -> Option<String> {
    let lines = lines_of(sdp);
    if !lines.iter().any(|line| line.origin) {
        return None;
    }
    let kept: Vec<String> =
        lines.iter().filter(|line| !line.origin).map(|line| read(line.text)).collect();
    Some(kept.join("\n"))
}

/// `sdp` with `origin` as the value of its first session-level `o=` line,
/// read as text whatever it says, and every later session-level `o=` line
/// removed with its line end; every other byte as written. `None` where `sdp`
/// has no such line, or where `origin` holds a line break.
pub fn under_origin_as_text(sdp: &[u8], origin: &str) -> Option<Vec<u8>> {
    if origin.bytes().any(|b| b == b'\r' || b == b'\n') {
        return None;
    }
    let lines = lines_of(sdp);
    let mut out = Vec::with_capacity(sdp.len().saturating_add(origin.len()));
    let mut stated = false;
    for line in &lines {
        match (line.origin, stated) {
            (false, _) => out.extend_from_slice(sdp.get(line.start..line.next)?),
            (true, false) => {
                let value_end = line.start.checked_add(line.text.len())?;
                out.extend_from_slice(b"o=");
                out.extend_from_slice(origin.as_bytes());
                out.extend_from_slice(sdp.get(value_end..line.next)?);
                stated = true;
            }
            (true, true) => {}
        }
    }
    stated.then_some(out)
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

    /// A description stating a second session-level `o=` line leaves with
    /// one: the second goes with its line end, an `o=` line after `m=` stays,
    /// and what lies apart from the origin ignores every session-level one.
    #[test]
    fn a_second_session_origin_is_removed() {
        let two = b"v=0\r\no=a 1 1 IN IP4 x\r\no=b 2 2 IN IP4 y\r\ns=-\r\nm=audio 1 RTP/AVP 0\r\no=c 3 3 IN IP4 z\r\n";
        let owned = under_origin_as_text(two, "- 7 2 IN IP4 203.0.113.1").unwrap();
        let one = b"v=0\r\no=- 7 2 IN IP4 203.0.113.1\r\ns=-\r\nm=audio 1 RTP/AVP 0\r\no=c 3 3 IN IP4 z\r\n";
        assert_eq!(owned, one.to_vec());
        assert_eq!(apart_from_origin(two), apart_from_origin(&owned));
        let other = b"v=0\r\no=a 1 1 IN IP4 x\r\no=q 9 9 IN IP4 w\r\ns=-\r\nm=audio 1 RTP/AVP 0\r\no=c 3 3 IN IP4 z\r\n";
        assert_eq!(apart_from_origin(two), apart_from_origin(other));
        let last = under_origin_as_text(b"v=0\no=a 1 1 IN IP4 x\ns=-\no=b 2 2 IN IP4 y", "z");
        assert_eq!(last, Some(b"v=0\no=z\ns=-\n".to_vec()));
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
