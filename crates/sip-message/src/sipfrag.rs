//! `message/sipfrag` payloads (RFC 3420): built for the REFER subscription
//! NOTIFY sequence, which echoes the current state of the transferred-to call
//! back to the referrer, and read back for
//! the header fields a fragment carries.

use std::borrow::Cow;

use crate::{CustomParser, SipHeader};

/// Build a sipfrag body containing only a SIP status line (RFC 3515 §2.4.4):
/// `SIP/2.0 <code> <reason>\r\n` as UTF-8 bytes, with the single trailing CRLF
/// RFC 3420 §2.1 requires. No further MIME encoding is added — callers place
/// this verbatim in the NOTIFY body.
pub fn sipfrag_from_status(code: u16, reason: &str) -> Vec<u8> {
    format!("SIP/2.0 {code} {reason}\r\n").into_bytes()
}

/// The status code of a fragment that starts with a status line
/// (`SIP/2.0 <code> <reason>`, RFC 3420 §2, the version in any case per RFC
/// 3261 §7.1); None for a request line, no start line, or a code that does not
/// read as three digits.
pub fn status(fragment: &[u8]) -> Option<u16> {
    let (version, rest) = fragment.split_at_checked(b"SIP/2.0 ".len())?;
    if !version.eq_ignore_ascii_case(b"SIP/2.0 ") {
        return None;
    }
    let digits = rest.get(..3)?;
    let follows = rest.get(3).copied();
    if !digits.iter().all(u8::is_ascii_digit) || follows.is_some_and(|b| b != b' ' && b != b'\r') {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// The fragment with its Status-Line closed by CRLF (RFC 3261 §7.2
/// `Status-Line = SIP-Version SP Status-Code SP Reason-Phrase CRLF`, RFC 3420
/// §2), when it begins with one: a line ending in a bare LF or a bare CR gains
/// the other half, a line with no end gains CRLF, and every other byte is
/// kept. None for a fragment that does not begin with a Status-Line.
pub fn status_line_closed(fragment: &[u8]) -> Option<Cow<'_, [u8]>> {
    status(fragment)?;
    let lf = fragment.iter().position(|b| *b == b'\n');
    let (head, rest) = fragment.split_at_checked(lf.unwrap_or(fragment.len()))?;
    let (line, cr) = head.strip_suffix(b"\r").map_or((head, false), |l| (l, true));
    if line.get(b"SIP/2.0 200".len()) != Some(&b' ') || line.contains(&b'\r') {
        return None;
    }
    let missing: &[u8] = match (lf, cr) {
        (Some(_), true) => return Some(Cow::Borrowed(fragment)),
        (Some(_), false) => b"\r",
        (None, true) => b"\n",
        (None, false) => b"\r\n",
    };
    Some(Cow::Owned([head, missing, rest].concat()))
}

/// Whether the fragment begins with a Status-Line already closed by CRLF
/// (RFC 3261 §7.2, RFC 3420 §2): [`status_line_closed`] has nothing to add.
pub fn begins_with_closed_status_line(fragment: &[u8]) -> bool {
    matches!(status_line_closed(fragment), Some(Cow::Borrowed(_)))
}

/// The header fields of a fragment (RFC 3420 §2: an optional start line, then
/// header fields, then an optional blank line and body), read as the parser
/// reads a message's header block. A fragment without a start line is read
/// behind a status line of its own, and one without the closing blank line as
/// if it had one; a fragment the parser refuses yields none.
pub fn header_fields(fragment: &[u8]) -> Vec<SipHeader> {
    let first = fragment.split(|b| *b == b'\n').next().unwrap_or_default();
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    let mut image = Vec::with_capacity(fragment.len() + 20);
    let opens = first.get(..4).is_some_and(|lead| lead.eq_ignore_ascii_case(b"SIP/"));
    let closes = first
        .len()
        .checked_sub(b" SIP/2.0".len())
        .and_then(|at| first.get(at..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(b" SIP/2.0"));
    if !(opens || closes) {
        image.extend_from_slice(b"SIP/2.0 200 OK\r\n");
    }
    image.extend_from_slice(fragment);
    let closed =
        image.windows(4).any(|w| w == b"\r\n\r\n") || image.windows(2).any(|w| w == b"\n\n");
    if !closed {
        if !image.ends_with(b"\n") {
            image.extend_from_slice(b"\r\n");
        }
        image.extend_from_slice(b"\r\n");
    }
    CustomParser::fragment().parse_header_fields(&image).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(fragment: &[u8]) -> Vec<(String, String)> {
        header_fields(fragment)
            .into_iter()
            .map(|h| (h.name.as_str().to_string(), h.value.as_str().to_string()))
            .collect()
    }

    #[test]
    fn a_fragment_states_its_status_only_on_a_status_line() {
        assert_eq!(status(&sipfrag_from_status(503, "Service Unavailable")), Some(503));
        assert_eq!(status(b"SIP/2.0 200 OK"), Some(200));
        assert_eq!(status(b"sip/2.0 200 OK"), Some(200), "RFC 3261 §7.1: any case");
        assert_eq!(status(b"INVITE sip:b@h SIP/2.0\r\n"), None);
        assert_eq!(status(b"SIP/2.0 5030 X\r\n"), None);
        assert_eq!(status(b"To: <sip:b@h>\r\n"), None);
    }

    fn closed(fragment: &[u8]) -> Option<Vec<u8>> {
        status_line_closed(fragment).map(Cow::into_owned)
    }

    #[test]
    fn a_status_line_is_closed_by_crlf_and_every_other_byte_kept() {
        assert_eq!(closed(b"SIP/2.0 403 Forbidden"), Some(b"SIP/2.0 403 Forbidden\r\n".to_vec()));
        assert_eq!(closed(b"SIP/2.0 480 "), Some(b"SIP/2.0 480 \r\n".to_vec()), "empty phrase");
        assert_eq!(closed(b"SIP/2.0 486 Busy\r"), Some(b"SIP/2.0 486 Busy\r\n".to_vec()));
        assert_eq!(
            closed(b"SIP/2.0 486 Busy\nWarning: 399 h \"x\"\n"),
            Some(b"SIP/2.0 486 Busy\r\nWarning: 399 h \"x\"\n".to_vec()),
            "a bare LF gains its CR; the lines after it stay as they are",
        );
        let already = b"SIP/2.0 200 OK\r\nSubject: hi\r\n";
        assert!(matches!(status_line_closed(already), Some(Cow::Borrowed(b)) if b == already));
    }

    #[test]
    fn a_fragment_not_led_by_a_status_line_is_not_closed() {
        for fragment in [
            &b"Forbidden"[..],
            b"",
            b"SIP/2.0 403",
            b"SIP/2.0 403\r\n",
            b"SIP/2.0 403 For\rbidden\r\n",
            b"REFER sip:b@h SIP/2.0\r\n",
            b"To: <sip:b@h>\r\n",
        ] {
            assert_eq!(closed(fragment), None, "{}", String::from_utf8_lossy(fragment));
        }
    }

    #[test]
    fn only_a_status_line_ending_in_crlf_begins_a_closed_fragment() {
        assert!(begins_with_closed_status_line(b"SIP/2.0 100 Trying\r\n"));
        assert!(begins_with_closed_status_line(b"SIP/2.0 200 OK\r\nSubject: hi\r\n"));
        for open in [
            &b"SIP/2.0 100 Trying"[..],
            b"SIP/2.0 100 Trying\n",
            b"SIP/2.0 100 Trying\r",
            b"",
            b"REFER sip:b@h SIP/2.0\r\n",
        ] {
            assert!(!begins_with_closed_status_line(open), "{}", String::from_utf8_lossy(open));
        }
    }

    #[test]
    fn a_fragment_yields_its_header_fields_with_or_without_a_start_line() {
        let with = b"SIP/2.0 200 OK\r\nFrom: \"Alice\" <sip:alice@example.com>;tag=1\r\n";
        assert_eq!(
            fields(with),
            [("From".to_string(), "\"Alice\" <sip:alice@example.com>;tag=1".to_string())]
        );
        let without = b"To: <sip:bob@example.com>\r\nSubject: hi\r\n\r\n";
        assert_eq!(fields(without).len(), 2);
        assert!(fields(&sipfrag_from_status(180, "Ringing")).is_empty());
        assert_eq!(fields(b"sip/2.0 200 OK\r\nFrom: <sip:a@example.com>;tag=1\r\n").len(), 1);
        assert_eq!(fields(b"INVITE sip:b@example.com sip/2.0\r\nSubject: hi\r\n").len(), 1);
    }
}
