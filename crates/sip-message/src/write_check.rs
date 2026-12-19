//! Whether caller text fits the RFC 3261 §25.1 class of the place a writer
//! puts it. A header line ends with CRLF and nowhere else (ADR-0053), and a
//! control byte other than HTAB stands in a value only as a quoted-pair's
//! escaped byte: text breaking either is refused, never written. Caller text
//! carries no NUL at all, so no peer reading a value up to its first NUL
//! reads another value than the one written. A header line is also held to
//! what the next hop's ingress reads ([`header_line`]). A caller holding text from
//! outside the stack checks it here and skips what is refused; a draft
//! refuses to freeze with a line it could not write whole, whichever writer
//! carried it ([`crate::draft::IncompleteDraft::Unwritable`]).

use std::fmt;

use crate::char_class::is_token_char;
use crate::control_bytes::{bare_control_byte, is_control, Escapes};
use crate::header::{is_single_valued, HeaderName};
use crate::parser::custom::headers::line_refusal;
use crate::parser::custom::scanner::header_block;
use crate::parser::{FirstIngressBound, SipParserLimits};
use crate::types::{SipHeader, SipRequest};

/// Where a writer was asked to put text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    /// A header field name: a `token`.
    HeaderName,
    /// A From or To `tag` parameter's value: a `token`.
    Tag,
    /// A header field value: no NUL, and no other control byte but HTAB
    /// outside a quoted-pair.
    HeaderValue,
    /// A status line's reason phrase: no control byte but HTAB.
    ReasonPhrase,
    /// Text a writer carries as a `quoted-string` (a display name, a
    /// parameter value that is no token): no CR, LF or NUL; the writer
    /// escapes every other control byte as a quoted-pair.
    QuotedText,
    /// The user part of a sip or sips URI, or a parameter inside it (RFC
    /// 3261 §25.1, RFC 3966 §3): a byte the place does not admit is written
    /// as an escape; CR, LF, NUL and a `%` that starts no escape are refused.
    UriUser,
    /// A parameter of a sip or sips URI (RFC 3261 §25.1 `uri-parameter`): a
    /// byte `paramchar` does not admit is written as an escape; CR, LF, NUL
    /// and a `%` that starts no escape are refused.
    UriParam,
    /// A request or status line as rendered.
    StartLine,
    /// The lines of one header: one, for a single-valued header.
    HeaderLines,
    /// The head of a message: its start line and every header line.
    Head,
    /// A MIME part of a body: its head and content read as a part
    /// ([`crate::multipart::Part`]).
    BodyPart,
}

impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Position::HeaderName => "header name",
            Position::Tag => "tag",
            Position::HeaderValue => "header value",
            Position::ReasonPhrase => "reason phrase",
            Position::QuotedText => "quoted text",
            Position::UriUser => "URI user",
            Position::UriParam => "URI parameter",
            Position::StartLine => "start line",
            Position::HeaderLines => "header lines",
            Position::Head => "head",
            Position::BodyPart => "body part",
        })
    }
}

/// Text a writer refused: where it was to go and the first byte that does
/// not fit there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRefusal {
    pub position: Position,
    pub reason: String,
}

impl fmt::Display for WriteRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} refused: {}", self.position, self.reason)
    }
}

impl std::error::Error for WriteRefusal {}

/// A header name: `token = 1*(alphanum / "-" / "." / "!" / "%" / "*" / "_" /
/// "+" / "`" / "'" / "~")`.
pub fn header_name(name: &str) -> Result<(), WriteRefusal> {
    token(Position::HeaderName, name)
}

/// A From or To `tag` parameter's value (RFC 3261 §19.3): `tag-param = "tag"
/// EQUAL token`, so neither empty nor holding a byte outside the token class.
pub fn tag(value: &str) -> Result<(), WriteRefusal> {
    token(Position::Tag, value)
}

fn token(position: Position, text: &str) -> Result<(), WriteRefusal> {
    if text.is_empty() {
        return Err(refusal(position, "empty".to_string()));
    }
    match text.bytes().position(|b| !is_token_char(b)) {
        Some(at) => Err(refusal(position, byte_reason(text, at))),
        None => Ok(()),
    }
}

/// A header value: no NUL, and no other control byte but HTAB outside a
/// quoted-pair of a quoted-string.
pub fn header_value(value: &str) -> Result<(), WriteRefusal> {
    value_refusal(value, Escapes::of(None))
        .map_or(Ok(()), |reason| Err(refusal(Position::HeaderValue, reason)))
}

/// One header line: [`header_name`], its value holding a quoted-pair only in
/// a quoted-string or comment its header's grammar has, and nothing the
/// ingress of a next hop refuses: a line past the datagram and a value a gate
/// of its known header refuses (ADR-0001).
pub fn header_line(name: &str, value: &str) -> Result<(), WriteRefusal> {
    let max_length = SipParserLimits::DEFAULT.max_header_length;
    line_read_as(name, HeaderName::known(name).as_ref(), value, max_length)
}

/// [`header_line`] on a new request (one with no To-tag), which its next hop
/// reads at first ingress: the line held to `bound` too.
pub fn new_request_line(
    name: &str,
    value: &str,
    bound: &FirstIngressBound,
) -> Result<(), WriteRefusal> {
    line_read_as(name, HeaderName::known(name).as_ref(), value, bound.header_length)
}

/// The head of `request`, a new request a writer built (one with no
/// To-tag), held to the bound on the lines of a head its next hop reads it
/// under at first ingress: at most `bound.header_lines`, the start line
/// included, counted as that reader counts them
/// ([`header_block`]).
pub fn new_request_head(
    request: &SipRequest,
    bound: &FirstIngressBound,
) -> Result<(), WriteRefusal> {
    let lines = header_block(request.image()).map_or(usize::MAX, |block| block.lines);
    if lines <= bound.header_lines {
        return Ok(());
    }
    let reason = format!("{lines} lines past the first-ingress bound {}", bound.header_lines);
    Err(refusal(Position::Head, reason))
}

/// [`header_line`] with the name read as the header `known` (`None`: an
/// extension header), whatever SIP resolves `name` to: a reader with a
/// vocabulary of its own, a MIME part head's, states which grammar a name
/// takes.
pub(crate) fn line_read_as(
    name: &str,
    known: Option<&HeaderName>,
    value: &str,
    max_length: usize,
) -> Result<(), WriteRefusal> {
    header_name(name)?;
    let reason = value_refusal(value, Escapes::of(known))
        .or_else(|| Some(line_refusal(name, known, value, max_length)?.reason));
    match reason {
        Some(reason) => Err(refusal(Position::HeaderValue, format!("{name}: {reason}"))),
        None => Ok(()),
    }
}

/// Every line a writer states for one header: at most one of a single-valued
/// header ([`repeated_single`]), and each a [`header_line`], or a
/// [`new_request_line`] under `first_ingress` on a new request.
pub fn header_lines<S: AsRef<str>>(
    name: &str,
    values: &[S],
    first_ingress: Option<&FirstIngressBound>,
) -> Result<(), WriteRefusal> {
    if let Some(refused) = repeated_single(name, values.len()) {
        return Err(refused);
    }
    values.iter().try_for_each(|value| match first_ingress {
        Some(bound) => new_request_line(name, value.as_ref(), bound),
        None => header_line(name, value.as_ref()),
    })
}

/// The refusal of `count` lines stated for the header `name` names when it is
/// single-valued (`header::SINGLE_VALUED`, RFC 3261 §7.3.1): a writer leaves
/// every one of them out, as though none was stated (ADR-0053 §7).
pub fn repeated_single(name: &str, count: usize) -> Option<WriteRefusal> {
    (count > 1 && is_single_valued(&HeaderName::from(name))).then(|| {
        refusal(Position::HeaderLines, format!("{name} is single-valued, {count} lines stated"))
    })
}

/// `lines` without every line of a single-valued header they state more than
/// once, names compared as the header they name (casing and compact forms
/// counted), each such header's refusal pushed onto `skipped`
/// ([`repeated_single`]).
pub fn one_line_each(lines: Vec<SipHeader>, skipped: &mut Vec<WriteRefusal>) -> Vec<SipHeader> {
    let mut stated: Vec<(HeaderName, usize)> = Vec::new();
    for line in &lines {
        let name = HeaderName::from(line.name.as_str());
        if !is_single_valued(&name) {
            continue;
        }
        match stated.iter_mut().find(|(seen, _)| seen.matches(&line.name)) {
            Some((_, count)) => *count += 1,
            None => stated.push((name, 1)),
        }
    }
    let mut refused: Vec<HeaderName> = Vec::new();
    for (name, count) in stated {
        if let Some(refusal) = repeated_single(name.as_wire_str(), count) {
            skipped.push(refusal);
            refused.push(name);
        }
    }
    if refused.is_empty() {
        return lines;
    }
    lines.into_iter().filter(|line| !refused.iter().any(|name| name.matches(&line.name))).collect()
}

/// A reason phrase: any text but a control byte other than HTAB.
pub fn reason_phrase(text: &str) -> Result<(), WriteRefusal> {
    match text.bytes().position(is_control) {
        Some(at) => Err(refusal(Position::ReasonPhrase, byte_reason(text, at))),
        None => Ok(()),
    }
}

/// Text a writer quotes where it is no token (a display name, a `gen-value`):
/// any text but CR, LF and NUL, the rest escaped as the grammar asks.
pub fn quoted_text(text: &str) -> Result<(), WriteRefusal> {
    match text.bytes().position(|b| matches!(b, b'\r' | b'\n' | 0)) {
        Some(at) => Err(refusal(Position::QuotedText, byte_reason(text, at))),
        None => Ok(()),
    }
}

/// Why caller text cannot be a header value: a NUL, or a control byte outside
/// a quoted-pair.
fn value_refusal(value: &str, escapes: Escapes) -> Option<String> {
    let at = value
        .bytes()
        .position(|b| b == 0)
        .or_else(|| bare_control_byte(value.as_bytes(), escapes))?;
    Some(byte_reason(value, at))
}

/// Why a rendered header value cannot be written: a control byte outside a
/// quoted-pair, CR and LF included. The check a freeze runs on every header
/// line it renders, relayed ones too: a quoted-pair a peer sent passes.
pub(crate) fn rendered_value(text: &[u8], escapes: Escapes) -> Option<String> {
    let at = bare_control_byte(text, escapes)?;
    Some(byte_reason(&String::from_utf8_lossy(text), at))
}

/// Why a rendered start line cannot be written: a control byte other than
/// HTAB, CR and LF included, anywhere in it.
pub(crate) fn rendered_start_line(text: &[u8]) -> Option<String> {
    let at = text.iter().position(|&b| is_control(b))?;
    Some(byte_reason(&String::from_utf8_lossy(text), at))
}

fn refusal(position: Position, reason: String) -> WriteRefusal {
    WriteRefusal { position, reason }
}

fn byte_reason(text: &str, at: usize) -> String {
    let byte = text.as_bytes().get(at).copied().unwrap_or_default();
    format!("byte 0x{byte:02x} at {at} in {text:?}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip_str::SipStr;
    use crate::{CustomParser, SipParser};

    #[test]
    fn a_header_name_is_a_token() {
        assert!(header_name("X-Custom_1.a!%*+`'~").is_ok());
        for bad in ["", "X/Bad", "X A", "X:A", "X-A\r\nVia", "Ü"] {
            assert!(header_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_tag_is_a_token() {
        assert!(tag("a1-B.2!%*_+`'~").is_ok());
        for bad in ["", "two words", "a;b", "a=b", "\"q\"", "a\r\nVia"] {
            let refused = tag(bad).expect_err(bad);
            assert_eq!(refused.position, Position::Tag, "{bad:?}");
        }
    }

    #[test]
    fn a_value_holds_no_cr_lf_or_nul() {
        assert!(header_value("any text, \"quoted\", ü\t").is_ok());
        for bad in ["a\rb", "a\nb", "a\r\nVia: x", "a\0b", "\"a\\\r\""] {
            assert!(header_value(bad).is_err(), "{bad:?}");
            assert!(reason_phrase(bad).is_err(), "{bad:?}");
            assert!(quoted_text(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_comment_carries_a_quoted_pair_where_the_header_has_comments() {
        assert!(header_line("Server", "stack/1 (a \\\x07 b)").is_ok());
        assert!(header_line("X-Note", "stack/1 (a \\\x07 b)").is_err());
    }

    #[test]
    fn a_quoted_pair_stands_only_where_the_header_quotes() {
        assert!(header_line("X-Note", "\"a \\\x07 b\"").is_ok());
        assert!(header_line("Organization", "\"a \\\x07 b\"").is_err());
        assert!(header_line("Server", "\"a \\\x07 b\"").is_err());
    }

    /// A value the next hop's ingress refuses is no line a writer sends.
    #[test]
    fn a_line_ingress_refuses_is_refused() {
        assert!(header_line("Expires", "3600").is_ok());
        for (name, value) in [
            ("Expires", "soon"),
            ("Min-SE", "ninety"),
            ("Content-Disposition", ""),
            ("Event", "a b"),
            ("Warning", "399 host \"open"),
        ] {
            assert!(header_line(name, value).is_err(), "{name}: {value}");
        }
        let bound = FirstIngressBound::DEFAULT;
        let long = "x".repeat(bound.header_length - "X-Long: ".len());
        let past = format!("{long}x");
        assert!(new_request_line("X-Long", &long, &bound).is_ok(), "at the first-ingress bound");
        assert!(new_request_line("X-Long", &past, &bound).is_err(), "one past it");
        assert!(header_line("X-Long", &past).is_ok(), "past first ingress, the datagram bounds");
        let tight = FirstIngressBound { header_length: 64, ..bound };
        assert!(new_request_line("X-Long", &"x".repeat(60), &tight).is_err(), "the bound stated");
        assert!(header_line("X-Long", &"x".repeat(65_535)).is_err(), "past the datagram");
    }

    /// Whether the parser reads an OPTIONS carrying the line `name: value`
    /// under a line bound of `bound`.
    fn the_parser_reads(name: &str, value: &str, bound: usize) -> bool {
        let raw = format!(
            "OPTIONS sip:b@192.0.2.1 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.2:5060;branch=z9hG4bK-1\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:a@192.0.2.2>;tag=a\r\n\
             To: <sip:b@192.0.2.1>\r\n\
             Call-ID: c@192.0.2.2\r\n\
             CSeq: 1 OPTIONS\r\n\
             {name}: {value}\r\n\
             Content-Length: 0\r\n\r\n"
        );
        let limits = SipParserLimits { max_header_length: bound, ..SipParserLimits::DEFAULT };
        CustomParser::ingress(limits).parse(raw.as_bytes()).is_ok()
    }

    /// A line the writer's check passes under a line bound is a line the
    /// parser reads under it, and the other way round, at the line's length
    /// and one byte under: a compact name counted in its long form, the SP
    /// and HTAB at a value's edges not counted, other white space counted.
    /// Each line is longer than every other line of the message.
    #[test]
    fn the_writer_passes_a_line_where_the_parser_reads_it() {
        let core = "v".repeat(200);
        let cases = [
            ("s", core.clone(), 209),
            ("Subject", format!(" \t{core}\t "), 209),
            ("X-A", format!("{core}\u{a0}"), 207),
            ("X-A", format!("\u{3000}{core}"), 208),
        ];
        for (name, value, length) in &cases {
            assert!(the_parser_reads(name, value, *length), "{name}: the parser reads at {length}");
            assert!(
                !the_parser_reads(name, value, length - 1),
                "{name}: refused at {}",
                length - 1
            );
            for bound in [length - 1, *length] {
                let first_ingress =
                    FirstIngressBound { header_length: bound, ..FirstIngressBound::DEFAULT };
                let writes = new_request_line(name, value, &first_ingress).is_ok();
                let reads = the_parser_reads(name, value, bound);
                assert_eq!(writes, reads, "{name}: {value:?} under {bound}");
            }
        }
    }

    /// A value gate judges the value the parser reads, its SP and HTAB edges
    /// trimmed: a value of blanks is an empty one, a number edged with blanks
    /// is that number.
    #[test]
    fn a_value_gate_judges_the_value_the_parser_reads() {
        let bound = SipParserLimits::DEFAULT.max_header_length;
        for (name, value) in [("Content-Disposition", " \t "), ("Expires", " 60\t")] {
            let writes = header_line(name, value).is_ok();
            assert_eq!(writes, the_parser_reads(name, value, bound), "{name}: {value:?}");
        }
        assert!(header_line("Expires", " 60\t").is_ok(), "the number is read");
        assert!(header_line("Content-Disposition", " \t ").is_err(), "an empty value is refused");
    }

    #[test]
    fn a_line_refusal_names_the_header() {
        let e = header_line("X-A", "a\r\nb").expect_err("refused");
        assert_eq!(e.position, Position::HeaderValue);
        assert!(e.reason.starts_with("X-A: byte 0x0d at 1"), "{e}");
    }

    #[test]
    fn a_single_valued_header_takes_one_line() {
        assert!(header_lines("Subject", &["one"], None).is_ok());
        assert!(header_lines("X-Note", &["one", "two"], None).is_ok());
        let e = header_lines("s", &["one", "two"], None).expect_err("Subject twice");
        assert_eq!(e.position, Position::HeaderLines);
        assert!(header_lines("X-A", &["a", "b\r\n"], None).is_err());
        let bound = FirstIngressBound { header_length: 8, ..FirstIngressBound::DEFAULT };
        assert!(header_lines("X-A", &["a"], Some(&bound)).is_ok());
        assert!(header_lines("X-A", &["a long value"], Some(&bound)).is_err());
    }

    #[test]
    fn every_line_of_a_single_valued_header_stated_twice_is_left_out() {
        let line = |n: &str, v: &str| SipHeader::new(SipStr::owned(n), SipStr::owned(v));
        let lines = vec![
            line("Subject", "one"),
            line("X-Note", "a"),
            line("s", "two"),
            line("X-Note", "b"),
            line("subject", "three"),
            line("Expires", "60"),
        ];
        let mut skipped = Vec::new();
        let kept = one_line_each(lines, &mut skipped);
        let names: Vec<&str> = kept.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, ["X-Note", "X-Note", "Expires"]);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert_eq!(skipped[0].position, Position::HeaderLines);
        assert!(skipped[0].reason.contains("3 lines"), "{}", skipped[0]);
    }

    #[test]
    fn a_freeze_finds_every_bare_control_byte() {
        for bad in [&b"a\0b"[..], b"a\rb", b"a\nb", b"a\x07b", b"\"a\\\r\""] {
            assert!(rendered_value(bad, Escapes::of(None)).is_some(), "{bad:?}");
            assert!(rendered_start_line(bad).is_some(), "{bad:?}");
        }
        assert!(
            rendered_value(b"\"a\\\0b\"", Escapes::of(None)).is_none(),
            "a quoted-pair a peer sent"
        );
        assert!(rendered_start_line(b"SIP/2.0 200 O\tK").is_none());
    }
}
