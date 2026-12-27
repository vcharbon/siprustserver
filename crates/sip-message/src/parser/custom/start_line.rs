//! SIP start-line parser — Request-Line and Status-Line. No regex.
//!
//!   Request-Line:  Method SP Request-URI SP SIP-Version CRLF
//!   Status-Line:   SIP-Version SP Status-Code SP Reason-Phrase CRLF

use super::scanner::{span_text, Scanner, Span, CR, LF, SP};
use crate::char_class::is_token_char;
use crate::control_bytes::is_control;
use crate::error::{RefusalAnswer, SipParseError};
use crate::parser::SipParserLimits;

/// The start line's elements as image spans — read out by the caller,
/// which owns the image the spans index into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLine {
    pub method: Span,
    pub uri: Span,
    pub version: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusLine {
    pub version: Span,
    pub status: u16,
    pub reason: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartLine {
    Request(RequestLine),
    Status(StatusLine),
}

/// Parse the start line, advancing past the CRLF terminator. `image` is the
/// decoded message text the scanner walks — spans index into it. A line of
/// another SIP version is refused.
pub fn parse_start_line(
    s: &mut Scanner,
    image: &str,
    limits: &SipParserLimits,
) -> Result<StartLine, SipParseError> {
    match read_start_line(s, image, limits)? {
        (start, None) => Ok(start),
        (_, Some(other_version)) => Err(other_version),
    }
}

/// [`parse_start_line`], but a request line refused for its SIP version alone
/// is read, and its refusal handed beside it: the caller refuses the message
/// with it once what the answer echoes is read.
pub(super) fn read_start_line(
    s: &mut Scanner,
    image: &str,
    limits: &SipParserLimits,
) -> Result<(StartLine, Option<SipParseError>), SipParseError> {
    let first_token = read_until_sp(s);
    if first_token.is_empty() {
        return Err(SipParseError::new("Empty start line"));
    }

    // Exactly one SP between elements (RFC 3261 §7.1).
    if s.peek() != Some(SP) {
        return Err(SipParseError::new("Expected SP after first start-line token"));
    }
    s.advance();

    // Multiple SP in request line is invalid (3.1.2.9).
    if s.peek() == Some(SP) {
        return Err(SipParseError::new("Multiple SP in start line"));
    }

    // A status line opens with the SIP-Version, case-insensitive (§7.1); no
    // method holds the `/`, which is no token character.
    let first = span_text(image, &first_token)?;
    if first.get(..4).is_some_and(|lead| lead.eq_ignore_ascii_case("SIP/")) {
        parse_status_line(s, image, first_token).map(|line| (StartLine::Status(line), None))
    } else {
        parse_request_line(s, image, first_token, limits)
            .map(|(line, other_version)| (StartLine::Request(line), other_version))
    }
}

/// The request line and, when its version reads but is not 2.0, that refusal.
fn parse_request_line(
    s: &mut Scanner,
    image: &str,
    method: Span,
    limits: &SipParserLimits,
) -> Result<(RequestLine, Option<SipParseError>), SipParseError> {
    // `Method = INVITEm / … / extension-method`, a token (§25.1).
    let method_text = span_text(image, &method)?;
    if limits.wire_grammar && !method_text.bytes().all(is_token_char) {
        return Err(SipParseError::new(format!("Method is not a token: {method_text:?}")));
    }

    // Request-URI must not be enclosed in angle brackets (3.1.2.7).
    if s.peek() == Some(0x3c) {
        return Err(SipParseError::new("Request-URI must not be enclosed in angle brackets"));
    }

    let uri = read_until_sp(s);
    if uri.is_empty() {
        return Err(SipParseError::new("Empty Request-URI"));
    }
    if uri.len() > limits.max_uri_length {
        return Err(SipParseError::new(format!(
            "Request-URI length {} exceeds limit {}",
            uri.len(),
            limits.max_uri_length
        )));
    }

    if s.peek() != Some(SP) {
        return Err(SipParseError::new("Expected SP after Request-URI"));
    }
    s.advance();

    // SIP-Version: rest until CRLF, no trailing whitespace (3.1.2.10).
    let version = read_until_crlf(s);
    let version_text = span_text(image, &version)?;
    if version_text != crate::whitespace::trim_end(version_text) {
        return Err(SipParseError::new("Trailing whitespace in request line"));
    }
    if !is_sip_version(version_text) {
        return Err(unsupported_version(version_text));
    }
    let other_version = (!is_sip_2_0(version_text))
        .then(|| unsupported_version(version_text).with_answer(RefusalAnswer::UnsupportedVersion));

    s.expect_crlf()?;

    Ok((RequestLine { method, uri, version }, other_version))
}

fn parse_status_line(
    s: &mut Scanner,
    image: &str,
    version: Span,
) -> Result<StatusLine, SipParseError> {
    let version_text = span_text(image, &version)?;
    if !is_sip_2_0(version_text) {
        return Err(unsupported_version(version_text));
    }

    // Status-Code: exactly 3 digits.
    let status_span = read_until_sp(s);
    let status_str = span_text(image, &status_span)?;
    let status = match status_str.parse::<u16>() {
        Ok(status) if status_str.len() == 3 && status_str.bytes().all(|b| b.is_ascii_digit()) => {
            status
        }
        _ => return Err(SipParseError::new(format!("Invalid status code: {status_str:?}"))),
    };
    if let Some(refusal) = status_refusal(status) {
        return Err(refusal);
    }

    // SP before reason phrase, but the reason may be empty (3.1.1.13) so the
    // SP is optional in that case.
    s.skip_if(SP);

    // Reason-Phrase holds no control byte but HTAB (RFC 3261 §25.1).
    let reason = read_until_crlf(s);
    if let Some(byte) = span_text(image, &reason)?.bytes().find(|&b| is_control(b)) {
        return Err(SipParseError::new(format!(
            "Reason phrase holds control byte 0x{byte:02x} (RFC 3261 §25.1)"
        )));
    }
    s.expect_crlf()?;

    Ok(StatusLine { version, status, reason })
}

/// Whether `raw`, a message this stack wrote, is a response: its first bytes
/// are a status line's version (RFC 3261 §7.2).
pub fn is_written_response(raw: &[u8]) -> bool {
    raw.starts_with(b"SIP/2.0 ")
}

/// Whether `version` is SIP/2.0, compared ignoring ASCII case (RFC 3261 §7.1).
pub(crate) fn is_sip_2_0(version: &str) -> bool {
    version.eq_ignore_ascii_case(crate::draft::SIP_VERSION)
}

/// Whether `version` reads as a SIP-Version: `SIP/` in any case, digits, a dot
/// and digits (RFC 3261 §25.1).
fn is_sip_version(version: &str) -> bool {
    let number = |digits: &str| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    version
        .split_once('/')
        .filter(|(name, _)| name.eq_ignore_ascii_case("SIP"))
        .and_then(|(_, numbers)| numbers.split_once('.'))
        .is_some_and(|(major, minor)| number(major) && number(minor))
}

/// The refusal of a start line whose version is not 2.0.
fn unsupported_version(version: &str) -> SipParseError {
    SipParseError::new(format!("Unsupported SIP version: {version:?}"))
}

/// Read bytes up to SP, or up to the line end (an empty reason phrase),
/// without consuming the delimiter.
fn read_until_sp(s: &mut Scanner) -> Span {
    s.take_while(|b| b != SP && b != CR && b != LF)
}

/// Read bytes up to the line's CRLF, without consuming it.
fn read_until_crlf(s: &mut Scanner) -> Span {
    s.take_while(|b| b != CR && b != LF)
}

/// The refusal a status code draws in any reading, built or received: RFC 3261
/// §7.2 gives it six classes, 100 to 699.
pub(crate) fn status_refusal(status: u16) -> Option<SipParseError> {
    (!is_status_code(status))
        .then(|| SipParseError::new(format!("Status code out of range: {status}")))
}

/// Whether a message can carry `status` (RFC 3261 §7.2: six classes).
pub fn is_status_code(status: u16) -> bool {
    (100..=699).contains(&status)
}
