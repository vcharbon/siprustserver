//! Lawful oddities of a request's header block, applied to the datagram as it
//! leaves (RFC 3261 §7.3.1, §25.1): each [`HeadQuirk`] is a spelling the
//! grammar allows and a tidy writer never produces. The transaction keeps the
//! message as built; no quirk changes a header's value past its linear white
//! space, its `Call-ID` or its `CSeq` number and method, and the body and its
//! `Content-Length` are left as they are.

use crate::quirk_set::{Quirk, QuirkSet};

/// One lawful oddity of a header block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum HeadQuirk {
    /// The header groups in reverse order, the `Via` group first and each
    /// name's own lines in their order (§7.3.1).
    Reorder = 1 << 0,
    /// SP and HTAB before every colon, more after it (`HCOLON`, §25.1).
    ColonSpace = 1 << 1,
    /// A line fold before each `;` and `,` outside quotes and angle brackets,
    /// in the headers whose grammar separates with `SEMI` or `COMMA`, which
    /// take `SWS` (§25.1).
    Fold = 1 << 2,
    /// Every `Allow` and `Supported` list split one value to a line (§7.3.1).
    Split = 1 << 3,
    /// Spaces around each `;` and `=` of the header parameters of `From`,
    /// `To`, `Contact` and `Via` (`SEMI`, `EQUAL`, §25.1).
    ParamSpace = 1 << 4,
    /// No white space after any colon: `Name:value` (`HCOLON` ends in `SWS`,
    /// which may be empty, §25.1).
    Tight = 1 << 5,
    /// An HTAB, not a SP, between the `CSeq` number and method (`LWS`,
    /// §20.16).
    CseqTab = 1 << 6,
    /// A run of [`WIDE_RUN`] SP after the `To` colon (`SWS`, §25.1).
    WideSpace = 1 << 7,
}

/// The SP a [`HeadQuirk::WideSpace`] puts after the `To` colon: a long line
/// well inside a datagram's size bound.
pub const WIDE_RUN: usize = 1024;

impl Quirk for HeadQuirk {
    const ALL: &'static [HeadQuirk] = &[
        HeadQuirk::Reorder,
        HeadQuirk::ColonSpace,
        HeadQuirk::Fold,
        HeadQuirk::Split,
        HeadQuirk::ParamSpace,
        HeadQuirk::Tight,
        HeadQuirk::CseqTab,
        HeadQuirk::WideSpace,
    ];

    fn bit(self) -> u16 {
        self as u16
    }

    fn label(self) -> &'static str {
        match self {
            HeadQuirk::Reorder => "reorder",
            HeadQuirk::ColonSpace => "colon-space",
            HeadQuirk::Fold => "fold",
            HeadQuirk::Split => "split",
            HeadQuirk::ParamSpace => "param-space",
            HeadQuirk::Tight => "tight",
            HeadQuirk::CseqTab => "cseq-tab",
            HeadQuirk::WideSpace => "wide-space",
        }
    }
}

/// A set of [`HeadQuirk`]s.
pub type HeadQuirks = QuirkSet<HeadQuirk>;

impl QuirkSet<HeadQuirk> {
    /// The bytes these quirks add that a size budget counts: the
    /// [`HeadQuirk::WideSpace`] run (each other quirk adds a few per line).
    pub fn run_bytes(self) -> usize {
        if self.has(HeadQuirk::WideSpace) {
            WIDE_RUN
        } else {
            0
        }
    }

    /// `datagram` with its header block spelled under these quirks, its
    /// start line and body unchanged. A datagram with no blank line ending
    /// its head is returned as it is.
    pub fn apply(self, datagram: &[u8]) -> Vec<u8> {
        if self.is_empty() {
            return datagram.to_vec();
        }
        let Some(end) = datagram.windows(4).position(|w| w == b"\r\n\r\n") else {
            return datagram.to_vec();
        };
        let Ok(head) = std::str::from_utf8(&datagram[..end]) else {
            return datagram.to_vec();
        };
        let mut lines = head.split("\r\n");
        let start = lines.next().unwrap_or_default();
        let mut headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
            .collect();
        if self.has(HeadQuirk::Split) {
            headers = headers.into_iter().flat_map(split_list).collect();
        }
        if self.has(HeadQuirk::Reorder) {
            headers = reordered(headers);
        }
        let mut out = String::from(start);
        for (name, value) in headers {
            let value =
                if self.has(HeadQuirk::ParamSpace) { param_spaced(&name, &value) } else { value };
            let value =
                if self.has(HeadQuirk::Fold) && separated(&name) { folded(&value) } else { value };
            let value = if self.has(HeadQuirk::CseqTab) && named(&name, "CSeq", None) {
                value.replacen(' ', "\t", 1)
            } else {
                value
            };
            let before = if self.has(HeadQuirk::ColonSpace) { " \t:" } else { ":" };
            let after = match (self.has(HeadQuirk::Tight), self.has(HeadQuirk::ColonSpace)) {
                (true, _) => "",
                (false, true) => "  ",
                (false, false) => " ",
            };
            out.push_str("\r\n");
            out.push_str(&name);
            out.push_str(before);
            out.push_str(after);
            if self.has(HeadQuirk::WideSpace) && named(&name, "To", Some("t")) {
                out.push_str(&" ".repeat(WIDE_RUN));
            }
            out.push_str(&value);
        }
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&datagram[end..]);
        bytes
    }
}

/// Whether `name` is the long or compact form of `long` / `compact`.
fn named(name: &str, long: &str, compact: Option<&str>) -> bool {
    name.eq_ignore_ascii_case(long) || compact.is_some_and(|c| name.eq_ignore_ascii_case(c))
}

/// Whether `name`'s grammar separates its values and parameters with `SEMI`
/// and `COMMA` and whose values are name-addrs or tokens, never a bare URI
/// a fold would split (§25.1, RFC 4028 §4).
fn separated(name: &str) -> bool {
    const NAMES: [(&str, Option<&str>); 10] = [
        ("Via", Some("v")),
        ("From", Some("f")),
        ("To", Some("t")),
        ("Contact", Some("m")),
        ("Route", None),
        ("Supported", Some("k")),
        ("Allow", None),
        ("Accept", None),
        ("Content-Type", Some("c")),
        ("Session-Expires", Some("x")),
    ];
    NAMES.iter().any(|(long, compact)| named(name, long, *compact))
}

/// An `Allow` or `Supported` line split one value to a line; any other kept.
fn split_list((name, value): (String, String)) -> Vec<(String, String)> {
    let list = named(&name, "Allow", None) || named(&name, "Supported", Some("k"));
    let values: Vec<&str> = value.split(',').map(str::trim).filter(|v| !v.is_empty()).collect();
    if !list || values.len() < 2 {
        return vec![(name, value)];
    }
    values.into_iter().map(|v| (name.clone(), v.to_string())).collect()
}

/// The header groups in reverse order of first appearance, the `Via` group
/// first, each name's own lines in their order.
fn reordered(headers: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut groups: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for (name, value) in headers {
        let key = name.to_ascii_lowercase();
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, lines)) => lines.push((name, value)),
            None => groups.push((key, vec![(name, value)])),
        }
    }
    let is_via = |k: &str| k == "via" || k == "v";
    let (via, rest): (Vec<_>, Vec<_>) = groups.into_iter().partition(|(k, _)| is_via(k));
    via.into_iter().chain(rest.into_iter().rev()).flat_map(|(_, lines)| lines).collect()
}

/// Each byte of `value` with whether it lies outside quotes and angle
/// brackets, a quoted pair counted inside.
fn outside(value: &str) -> Vec<(char, bool)> {
    let (mut quoted, mut angled, mut escaped) = (false, false, false);
    value
        .chars()
        .map(|c| {
            let out = !quoted && !angled;
            match c {
                _ if escaped => escaped = false,
                '\\' if quoted => escaped = true,
                '"' if !angled => quoted = !quoted,
                '<' if !quoted => angled = true,
                '>' if !quoted => angled = false,
                _ => {}
            }
            (c, out && c != '"' && c != '<')
        })
        .collect()
}

/// `value` with a fold before each `;` and `,` outside quotes and brackets.
fn folded(value: &str) -> String {
    outside(value)
        .into_iter()
        .map(|(c, out)| match c {
            ';' | ',' if out => format!("\r\n\t{c}"),
            _ => c.to_string(),
        })
        .collect()
}

/// `value` of a `From`, `To`, `Contact` or `Via` header with spaces around
/// each `;` and `=` outside quotes and brackets; any other header's kept.
fn param_spaced(name: &str, value: &str) -> String {
    let spaced = named(name, "From", Some("f"))
        || named(name, "To", Some("t"))
        || named(name, "Contact", Some("m"))
        || named(name, "Via", Some("v"));
    if !spaced || value.trim() == "*" {
        return value.to_string();
    }
    let mut params = false;
    outside(value)
        .into_iter()
        .map(|(c, out)| match c {
            ';' if out => {
                params = true;
                " ; ".to_string()
            }
            '=' if out && params => " = ".to_string(),
            _ => c.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVITE: &str = "INVITE sip:bob@192.0.2.2 SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-1;rport\r\n\
Max-Forwards: 70\r\n\
From: \"a;b=c, d\" <sip:alice@192.0.2.1;transport=udp>;tag=t1\r\n\
To: <sip:bob@192.0.2.2>\r\n\
Call-ID: c1@192.0.2.1\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:alice@192.0.2.1:5060>\r\n\
Supported: 100rel, timer\r\n\
Allow: INVITE, ACK, BYE\r\n\
Content-Type: application/sdp\r\n\
Content-Length: 4\r\n\r\nv=0\n";

    fn parsed(bytes: &[u8]) -> sip_message::SipRequest {
        use sip_message::SipParser;
        match sip_message::CustomParser::new().parse(bytes).expect("the datagram parses") {
            sip_message::SipMessage::Request(r) => r,
            other => panic!("not a request: {other:?}"),
        }
    }

    /// Under every set of quirks the datagram parses to the same request: its
    /// start line, Call-ID, CSeq, From tag, Via branch, the lists and the body.
    #[test]
    fn every_set_of_quirks_reads_as_the_same_request() {
        let tidy = parsed(INVITE.as_bytes());
        for bits in 0..1u16 << HeadQuirk::ALL.len() {
            let quirks = HeadQuirks::from_bits(bits);
            let odd = parsed(&quirks.apply(INVITE.as_bytes()));
            let label = quirks.label();
            assert_eq!(odd.request_uri().to_string(), tidy.request_uri().to_string(), "{label}");
            assert_eq!(odd.call_id(), tidy.call_id(), "{label}");
            assert_eq!(odd.cseq().seq(), tidy.cseq().seq(), "{label}");
            assert_eq!(odd.from().tag(), tidy.from().tag(), "{label}");
            assert_eq!(odd.top_via().branch(), tidy.top_via().branch(), "{label}");
            assert_eq!(odd.body(), tidy.body(), "{label}");
            assert_eq!(odd.contacts(), tidy.contacts(), "{label}");
            assert_eq!(odd.via().len(), tidy.via().len(), "{label}");
        }
    }

    #[test]
    fn the_quirks_spell_what_they_name() {
        let tight = [HeadQuirk::Tight, HeadQuirk::CseqTab, HeadQuirk::WideSpace];
        let all = tight.into_iter().fold(HeadQuirks::from_bits(u16::MAX), HeadQuirks::without);
        let odd = String::from_utf8(all.apply(INVITE.as_bytes())).expect("utf-8");
        assert!(odd.starts_with("INVITE sip:bob@192.0.2.2 SIP/2.0\r\nVia \t:  "), "{odd}");
        assert!(odd.contains("\"a;b=c, d\""), "a quoted string is left alone: {odd}");
        assert!(odd.contains("<sip:alice@192.0.2.1;transport=udp>"), "a URI is left alone: {odd}");
        assert!(odd.contains("> \r\n\t; tag = t1"), "{odd}");
        assert_eq!(odd.matches("\r\nSupported \t:  ").count(), 2, "{odd}");
        assert!(odd.ends_with("\r\n\r\nv=0\n"), "{odd}");
        assert_eq!(HeadQuirks::NONE.apply(INVITE.as_bytes()), INVITE.as_bytes());
    }

    /// `Name:value` on every line, an HTAB in the `CSeq`, the long run after
    /// the `To` colon, and the CSeq still read as number and method.
    #[test]
    fn the_tight_quirks_spell_what_they_name() {
        let quirks = HeadQuirks::of(&[HeadQuirk::Tight, HeadQuirk::CseqTab, HeadQuirk::WideSpace]);
        let odd = String::from_utf8(quirks.apply(INVITE.as_bytes())).expect("utf-8");
        assert!(odd.contains("\r\nMax-Forwards:70\r\n"), "{odd}");
        assert!(odd.contains("\r\nCSeq:1\tINVITE\r\n"), "{odd}");
        let run = format!("\r\nTo:{}<sip:bob@192.0.2.2>\r\n", " ".repeat(WIDE_RUN));
        assert!(odd.contains(&run), "{odd}");
        assert_eq!(quirks.run_bytes(), WIDE_RUN);
        assert_eq!(parsed(odd.as_bytes()).cseq().method().to_string(), "INVITE");
    }
}
