//! How a tool reads the messages it was handed (a capture's, a run's
//! recording): its own exemptions and bounds, which may admit more than any
//! deployment does (ADR-0053 §6). A reading is stated once, in the text of a
//! file the tool names (`sipflow --reading`), and refused whole when any line
//! of it does not read. A tool that states none reads
//! [`ToolReading::plain_rfc`]: no exemption, the parser's default bounds.
//!
//! The file holds one `key = value` per line; `#` starts a comment, and a
//! key appears at most once:
//!
//! ```text
//! exemptions = max-forwards:absent,bare-user-semicolon
//! max-header-length = 65535
//! max-uri-length = 65535
//! max-header-lines = 1000
//! max-datagram = 65535
//! ```

use bytes::Bytes;

use super::custom::{BodyReading, CustomParser};
use super::{Exemptions, SipParser, SipParserLimits, DATAGRAM_BYTES};
use crate::error::SipParseError;
use crate::types::SipMessage;
use crate::whitespace::trim;

/// A tool's reading of the messages it is handed.
#[derive(Debug, Clone)]
pub struct ToolReading {
    limits: SipParserLimits,
    parser: CustomParser,
    max_datagram: usize,
}

impl ToolReading {
    /// The RFC's reading: no exemption, the parser's default bounds.
    pub fn plain_rfc() -> Self {
        Self::of(SipParserLimits::DEFAULT, DATAGRAM_BYTES)
    }

    #[expect(clippy::disallowed_methods, reason = "the one place a tool reading is built")]
    fn of(limits: SipParserLimits, max_datagram: usize) -> Self {
        Self { parser: CustomParser::tool(limits.clone()), limits, max_datagram }
    }

    /// The reading `text` states, or every line that does not read, one per
    /// entry of the error.
    pub fn stated(text: &str) -> Result<Self, Vec<String>> {
        let mut problems = Vec::new();
        let mut seen: Vec<&str> = Vec::new();
        let mut limits = SipParserLimits::DEFAULT;
        let mut max_datagram = DATAGRAM_BYTES;
        for (n, line) in text.lines().enumerate() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            let line = trim(line.split_once('#').map_or(line, |(kept, _)| kept));
            if line.is_empty() {
                continue;
            }
            let at = n + 1;
            let Some((key, value)) = line.split_once('=').map(|(k, v)| (trim(k), trim(v))) else {
                problems.push(format!("line {at}: no `key = value` in {line:?}"));
                continue;
            };
            if seen.contains(&key) {
                problems.push(format!("line {at}: {key} stated twice"));
                continue;
            }
            seen.push(key);
            let read = match key {
                "exemptions" => Exemptions::read(Some(value)).map(|set| limits.exemptions = set),
                "max-header-length" => size(value).map(|n| limits.max_header_length = n),
                "max-uri-length" => size(value).map(|n| limits.max_uri_length = n),
                "max-header-lines" => size(value).map(|n| limits.max_header_lines = n),
                "max-datagram" => size(value).map(|n| max_datagram = n),
                _ => Err("is no key a reading states".to_string()),
            };
            if let Err(problem) = read {
                problems.push(format!("line {at}: {key} {problem}"));
            }
        }
        if problems.is_empty() {
            Ok(Self::of(limits, max_datagram))
        } else {
            Err(problems)
        }
    }

    /// The largest message, in bytes, this reading parses.
    pub fn max_datagram(&self) -> usize {
        self.max_datagram
    }

    /// The bounds and exemptions this reading parses under, for a party that
    /// reads the wire itself (a test agent) to read as the tool does.
    pub fn limits(&self) -> &SipParserLimits {
        &self.limits
    }

    /// The message `payload` holds and, where its body alone does not read as
    /// its type says (a coding the stack does not decode, a `multipart/…`
    /// body that does not read: RFC 2045, RFC 2046 §5.1), that refusal: the
    /// message then holds its body as bytes. Any other refusal is the
    /// parse's own, a body with no Content-Type (RFC 3261 §20.15) and a
    /// payload past [`max_datagram`](ToolReading::max_datagram) included.
    pub fn parse_body_aside(
        &self,
        payload: &[u8],
    ) -> Result<(SipMessage, Option<SipParseError>), SipParseError> {
        self.within_bound(payload)?;
        self.parser.read(Bytes::copy_from_slice(payload), BodyReading::Aside)
    }

    /// Refuses a payload past [`max_datagram`](ToolReading::max_datagram).
    fn within_bound(&self, payload: &[u8]) -> Result<(), SipParseError> {
        if payload.len() > self.max_datagram {
            return Err(SipParseError::new(format!(
                "datagram of {} bytes exceeds the reading's bound {}",
                payload.len(),
                self.max_datagram
            )));
        }
        Ok(())
    }
}

/// A payload past [`max_datagram`](ToolReading::max_datagram) is refused
/// before it is parsed.
impl SipParser for ToolReading {
    fn name(&self) -> &str {
        "tool-reading"
    }

    fn parse(&self, payload: &[u8]) -> Result<SipMessage, SipParseError> {
        self.within_bound(payload)?;
        self.parser.parse(payload)
    }
}

/// A size: a positive count of bytes or lines.
fn size(value: &str) -> Result<usize, String> {
    match value.parse::<usize>() {
        Ok(0) | Err(_) => Err(format!("wants a positive integer, got {value:?}")),
        Ok(n) => Ok(n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVITE_NO_MAX_FORWARDS: &str = "INVITE sip:bob@example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.5:5060;branch=z9hG4bK-reading\r\n\
From: <sip:alice@example.com>;tag=a\r\n\
To: <sip:bob@example.com>\r\n\
Call-ID: reading@192.0.2.5\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:alice@192.0.2.5>\r\n\
Content-Length: 0\r\n\r\n";

    /// A 200 whose `multipart/mixed` body has a part stating a Content-Length
    /// that is no number (RFC 2046 §5.1).
    const OK_PART_NOT_A_LENGTH: &str = "SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP 192.0.2.5:5060;branch=z9hG4bK-reading\r\n\
From: <sip:alice@example.com>;tag=a\r\n\
To: <sip:bob@example.com>;tag=b\r\n\
Call-ID: reading@192.0.2.5\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:bob@192.0.2.6>\r\n\
Content-Type: multipart/mixed;boundary=b1\r\n\
Content-Length: 66\r\n\r\n\
--b1\r\nContent-Type: text/plain\r\nContent-Length: xx\r\n\r\nab\r\n--b1--\r\n";

    /// A `multipart/mixed;boundary=b1` body whose part states a Content-Length
    /// that is no number.
    const PARTS_NOT_A_LENGTH: &str =
        "--b1\r\nContent-Type: text/plain\r\nContent-Length: xx\r\n\r\nab\r\n--b1--\r\n";

    /// An INVITE whose head adds `fields` over `body`.
    fn invite_carrying(fields: &str, body: &str) -> String {
        let head = format!("Max-Forwards: 70\r\n{fields}Content-Length: {}\r\n\r\n", body.len());
        INVITE_NO_MAX_FORWARDS.replace("Content-Length: 0\r\n\r\n", &head) + body
    }

    #[test]
    fn a_request_sets_aside_only_a_typed_body_refusal() {
        let reading = ToolReading::plain_rfc();
        let typed =
            invite_carrying("Content-Type: multipart/mixed;boundary=b1\r\n", PARTS_NOT_A_LENGTH);
        assert!(reading.parse(typed.as_bytes()).is_err(), "the plain parse refuses the body");
        let (_, aside) = reading.parse_body_aside(typed.as_bytes()).expect("the head reads");
        let aside = aside.expect("the body is set aside");
        assert!(aside.reason.contains("Content-Length"), "{}", aside.reason);
        let untyped = invite_carrying("", PARTS_NOT_A_LENGTH);
        let refused = reading.parse_body_aside(untyped.as_bytes()).expect_err("RFC 3261 §20.15");
        assert!(refused.reason.contains("no Content-Type"), "{}", refused.reason);
    }

    #[test]
    fn a_message_past_the_datagram_bound_is_refused_whatever_its_body_reads() {
        let raw = OK_PART_NOT_A_LENGTH.as_bytes();
        let at_bound =
            ToolReading::stated(&format!("max-datagram = {}\n", raw.len())).expect("reads");
        let (_, aside) = at_bound.parse_body_aside(raw).expect("within the bound the head reads");
        let aside = aside.expect("the body is set aside");
        assert!(aside.reason.contains("Content-Length"), "{}", aside.reason);
        let below =
            ToolReading::stated(&format!("max-datagram = {}\n", raw.len() - 1)).expect("reads");
        let refused = below.parse_body_aside(raw).expect_err("past the bound");
        assert!(refused.reason.contains("exceeds the reading's bound"), "{}", refused.reason);
    }

    #[test]
    fn an_exemption_the_reading_states_is_read_and_the_rfc_reading_refuses_it() {
        let raw = INVITE_NO_MAX_FORWARDS.as_bytes();
        assert!(ToolReading::plain_rfc().parse(raw).is_err(), "§8.1.1: Max-Forwards is mandatory");
        let stated =
            ToolReading::stated("exemptions = max-forwards:absent # the corpus holds it\n")
                .expect("the reading reads");
        assert!(stated.parse(raw).is_ok());
    }

    #[test]
    fn each_size_bounds_its_reading() {
        let raw = INVITE_NO_MAX_FORWARDS.as_bytes();
        let open = "exemptions = max-forwards:absent\n";
        let bounded = |line: &str| ToolReading::stated(&format!("{open}{line}\n")).expect("reads");
        assert!(bounded("max-datagram = 64").parse(raw).is_err());
        assert!(bounded("max-uri-length = 8").parse(raw).is_err());
        assert!(bounded("max-header-length = 20").parse(raw).is_err());
        assert!(bounded("max-header-lines = 4").parse(raw).is_err());
        let room = format!("max-datagram = {}", raw.len());
        assert!(bounded(&room).parse(raw).is_ok());
    }

    #[test]
    fn every_line_that_does_not_read_is_named_and_nothing_is_read() {
        let problems = ToolReading::stated(
            "exemptions = not-an-exemption\nmax-datagram = 0\nmax-uri-length = big\n\
             max-header-lines\nmax-blank = 3\nmax-datagram = 9\n",
        )
        .expect_err("refused");
        let joined = problems.join("\n");
        for named in ["line 1: exemptions", "line 2: max-datagram", "line 3: max-uri-length"] {
            assert!(joined.contains(named), "{named}: {joined}");
        }
        assert!(joined.contains("line 4: no `key = value`"), "{joined}");
        assert!(joined.contains("line 5: max-blank is no key"), "{joined}");
        assert!(joined.contains("line 6: max-datagram stated twice"), "{joined}");
        assert_eq!(problems.len(), 6, "{joined}");
    }

    #[test]
    fn a_file_with_crlf_line_ends_reads() {
        let stated =
            ToolReading::stated("exemptions = max-forwards:absent\r\nmax-datagram = 300\r\n")
                .expect("CRLF lines read");
        assert_eq!(stated.max_datagram(), 300);
    }

    #[test]
    fn a_blank_exemption_value_is_refused() {
        assert!(ToolReading::stated("exemptions =\n").is_err());
    }
}
