//! Compact header form expansion: every compact form the IANA registry of
//! SIP header fields lists, and no other. The forms of RFC 3261 §7.3.3,
//! Event's `o` and Allow-Events' `u` (RFC 6665 §8.2.1), Refer-To's `r` (RFC
//! 3515 §2.1), Referred-By's `b` (RFC 3892 §3), Session-Expires's `x` (RFC
//! 4028 §4), Accept-Contact's `a`, Reject-Contact's `j` and
//! Request-Disposition's `d` (RFC 3841), and Identity's `y` (RFC 8224). This
//! table is the one every reader of a header name consults.

use super::scanner::Span;
use crate::sip_str::{SharedText, SipStr};

/// Expand a single-character compact form to its canonical name; otherwise
/// return the wire name unchanged. Neither arm allocates: a canonical name is
/// a `'static` literal, an unexpanded name stays a span of the image.
pub fn expand_compact_form(text: &SharedText, name: Span) -> SipStr {
    match text.as_str().get(name.clone()).and_then(canonical_of) {
        Some(canonical) => SipStr::from_static(canonical),
        None => text.span(name.start, name.len()),
    }
}

/// Expand a compact form on a plain name — the borrowed twin of
/// [`expand_compact_form`] for callers that hold no message image.
pub fn expanded_name(name: &str) -> &str {
    canonical_of(name).unwrap_or(name)
}

/// The canonical long form a §7.3.3 compact name expands to, or `None` when
/// `name` is not a compact form — the public probe over the one table below,
/// so a consumer that must PUBLISH the mapping enumerates it rather than
/// keeping a second copy.
pub fn compact_form_canonical(name: &str) -> Option<&'static str> {
    canonical_of(name)
}

/// The canonical long form of a single-character compact name, its letter
/// compared ignoring ASCII case.
fn canonical_of(name: &str) -> Option<&'static str> {
    let [letter] = name.as_bytes() else {
        return None;
    };
    match letter.to_ascii_lowercase() {
        b'a' => Some("Accept-Contact"),
        b'b' => Some("Referred-By"),
        b'c' => Some("Content-Type"),
        b'd' => Some("Request-Disposition"),
        b'e' => Some("Content-Encoding"),
        b'f' => Some("From"),
        b'i' => Some("Call-ID"),
        b'j' => Some("Reject-Contact"),
        b'k' => Some("Supported"),
        b'l' => Some("Content-Length"),
        b'm' => Some("Contact"),
        b'o' => Some("Event"),
        b'r' => Some("Refer-To"),
        b's' => Some("Subject"),
        b't' => Some("To"),
        b'u' => Some("Allow-Events"),
        b'v' => Some("Via"),
        b'x' => Some("Session-Expires"),
        b'y' => Some("Identity"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::HeaderName;
    use crate::{CustomParser, SipMessage, SipParser, SipParserLimits};

    /// The compact forms the IANA registry of SIP header fields lists, each
    /// with its long name: every one it lists, and no other.
    const REGISTERED: [(char, &str); 19] = [
        ('a', "Accept-Contact"),
        ('b', "Referred-By"),
        ('c', "Content-Type"),
        ('d', "Request-Disposition"),
        ('e', "Content-Encoding"),
        ('f', "From"),
        ('i', "Call-ID"),
        ('j', "Reject-Contact"),
        ('k', "Supported"),
        ('l', "Content-Length"),
        ('m', "Contact"),
        ('o', "Event"),
        ('r', "Refer-To"),
        ('s', "Subject"),
        ('t', "To"),
        ('u', "Allow-Events"),
        ('v', "Via"),
        ('x', "Session-Expires"),
        ('y', "Identity"),
    ];

    /// Each letter, in either case, is the compact form the registry gives
    /// it, or none where the registry gives it none.
    #[test]
    fn the_table_is_the_registrys_compact_forms() {
        for letter in 'a'..='z' {
            let registered = REGISTERED.iter().find(|(c, _)| *c == letter).map(|(_, long)| *long);
            for spelled in [letter, letter.to_ascii_uppercase()] {
                let found = compact_form_canonical(&spelled.to_string());
                assert_eq!(found, registered, "{spelled}");
            }
        }
    }

    /// A header with a compact form is one header under either name: each
    /// name matches a line written under the other, and either is written
    /// under the long name.
    #[test]
    fn a_compact_form_and_its_long_name_are_one_header() {
        for (letter, long) in REGISTERED {
            let compact = letter.to_string();
            let (short, full) = (HeaderName::from(compact.as_str()), HeaderName::from(long));
            assert!(short.same_header(&full), "{compact} is {long}");
            assert!(short.matches(long) && full.matches(&compact), "{compact} matches {long}");
            assert_eq!(short.as_wire_str(), long, "{compact} is written as {long}");
        }
    }

    /// A request naming every header the registry gives a compact form by
    /// that form alone reads each line under the header's long name.
    #[test]
    fn every_compact_form_reads_as_its_long_name() {
        let lines = [
            ('v', "SIP/2.0/UDP 192.0.2.2:5060;branch=z9hG4bK-1"),
            ('f', "<sip:a@192.0.2.2>;tag=a"),
            ('t', "<sip:b@192.0.2.1>"),
            ('i', "c@192.0.2.2"),
            ('m', "<sip:a@192.0.2.2>"),
            ('k', "timer"),
            ('s', "a subject"),
            ('c', "application/sdp"),
            ('e', "gzip"),
            ('o', "dialog"),
            ('u', "presence"),
            ('r', "<sip:c@192.0.2.3>"),
            ('b', "<sip:d@192.0.2.4>"),
            ('x', "1800"),
            ('a', "*;audio"),
            ('j', "*;video"),
            ('d', "proxy"),
            ('y', "e30.e30.c2ln;info=<https://cert.example.org/a.cer>"),
            ('l', "0"),
        ];
        let head: String = lines.iter().map(|(c, v)| format!("{c}: {v}\r\n")).collect();
        let raw = format!(
            "OPTIONS sip:b@192.0.2.1 SIP/2.0\r\nMax-Forwards: 70\r\nCSeq: 1 OPTIONS\r\n{head}\r\n"
        );
        let read = CustomParser::ingress(SipParserLimits::DEFAULT).parse(raw.as_bytes());
        let Ok(SipMessage::Request(request)) = read else { panic!("read: {read:?}") };
        for (letter, value) in lines {
            let long = REGISTERED.iter().find(|(c, _)| *c == letter).map(|(_, l)| *l);
            let named: Vec<&str> = request
                .headers()
                .iter()
                .filter(|h| h.value.as_str() == value)
                .map(|h| h.name.as_str())
                .collect();
            assert_eq!(named.first().copied(), long, "{letter}: {value}");
        }
    }
}
