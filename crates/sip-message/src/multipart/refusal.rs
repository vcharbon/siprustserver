//! Why a multipart body does not read (RFC 2045, RFC 2046 §5.1), or why a
//! message body the stack reads is coded in a way it does not decode: each
//! refusal names the rule the body breaks. Every value it quotes is written as a debug
//! string, so a refusal's reason key holds its rule alone.

use std::fmt;

/// Why [`Multipart::read`](super::Multipart::read) refused a body, or why a
/// message body the stack reads (a `multipart/…` one, a session description
/// candidate) is refused for the codings its message states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultipartRefusal {
    /// The media type read is no `multipart/…` type.
    NotMultipart { media: String },
    /// The media type names no `boundary` parameter, or one with no value.
    NoBoundary,
    /// The boundary is not 1 to 70 `bchars` ending in no space.
    BoundaryForm { boundary: String },
    /// No delimiter line opens a part before a close delimiter or the body's
    /// end.
    NoPart,
    /// The occurrence of `--` and the boundary at byte `at` of the outermost
    /// body read breaks `fault`'s rule.
    Delimiter { at: usize, fault: DelimiterFault },
    /// No close delimiter ends the body.
    NoClose,
    /// The preamble or the epilogue holds, at byte `at` of the outermost
    /// body read, a control byte other than HTAB, CR or LF.
    DiscardText { at: usize },
    /// A line of a part's head is no field: `reason` says why.
    HeadLine { reason: String },
    /// A part states a field it may state once
    /// ([`SingleField`](super::SingleField)) more than once.
    Repeated { name: &'static str },
    /// A part states a `Content-Length` that is not `framed`, the length its
    /// delimiters give its content.
    ContentLength { stated: String, framed: usize },
    /// A range a reader was handed lies outside the body it reads.
    OutsideBody,
    /// A `multipart/…` body or part states a `Content-Transfer-Encoding`
    /// other than `7bit`, `8bit` or `binary`.
    MultipartTransferEncoding { encoding: String },
    /// A session description candidate, an `application/sdp` body or part
    /// disposed as a session's, states a `Content-Transfer-Encoding` other
    /// than an identity one, `7bit`, `8bit` or `binary`.
    SdpTransferEncoding { encoding: String },
    /// A body or part the stack reads states a `Content-Encoding` other than
    /// `identity`, which the stack does not decode. A request refused for it
    /// is answered `415` (RFC 3261 §8.2.3).
    ContentEncoding { coding: String },
    /// Multipart bodies nest past `max` levels, the outermost included.
    TooDeep { max: usize },
}

/// The rule an occurrence of `--` and the boundary breaks (RFC 2046
/// §5.1.1): before the close, every one starting a line is a delimiter line
/// whole, and nothing past the close reads as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelimiterFault {
    /// It starts a line that is neither a delimiter nor the close delimiter:
    /// `--boundary`, `--` for the close, transport padding, then a CRLF or
    /// the body's end.
    NotWhole,
    /// Its line's CRLF is the one ending the delimiter line before it.
    SharedLineBreak,
    /// It follows a bare LF or a bare CR, where a reader taking either for a
    /// line end reads a delimiter.
    BareLineBreak,
    /// It starts a line with the boundary in another case, where a reader
    /// comparing case aside reads a delimiter.
    OtherCase,
    /// It starts a line, or follows a bare line break, past the close.
    PastClose,
}

impl MultipartRefusal {
    /// Whether the refusal is of an encoding the stack does not decode, the
    /// one a request is answered `415 Unsupported Media Type` for.
    pub fn is_encoding(&self) -> bool {
        matches!(self, MultipartRefusal::ContentEncoding { .. })
    }
}

impl fmt::Display for DelimiterFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DelimiterFault::NotWhole => "starts a line that is no delimiter line of its own",
            DelimiterFault::SharedLineBreak => "shares its CRLF with the delimiter line before it",
            DelimiterFault::BareLineBreak => "follows a bare LF or CR",
            DelimiterFault::OtherCase => "starts a line with the boundary in another case",
            DelimiterFault::PastClose => "starts a line past the close delimiter",
        })
    }
}

impl fmt::Display for MultipartRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MultipartRefusal::NotMultipart { media } => {
                write!(f, "{media:?} is not a multipart media type (RFC 2046 §5.1)")
            }
            MultipartRefusal::NoBoundary => write!(f, "states no boundary (RFC 2046 §5.1.1)"),
            MultipartRefusal::BoundaryForm { boundary } => write!(
                f,
                "boundary {boundary:?} is not 1 to 70 bchars ending in no space (RFC 2046 §5.1.1)"
            ),
            MultipartRefusal::NoPart => {
                write!(f, "no delimiter line opens a part before the close (RFC 2046 §5.1.1)")
            }
            MultipartRefusal::Delimiter { at, fault } => {
                write!(f, "the delimiter at byte {at} {fault} (RFC 2046 §5.1.1)")
            }
            MultipartRefusal::NoClose => {
                write!(f, "no close delimiter ends the multipart body (RFC 2046 §5.1.1)")
            }
            MultipartRefusal::DiscardText { at } => write!(
                f,
                "the preamble or the epilogue holds a control byte at byte {at} (RFC 2046 §5.1.1)"
            ),
            MultipartRefusal::HeadLine { reason } => {
                write!(f, "a part header line is no field: {reason:?} (RFC 2045 §3, RFC 2046 §5.1)")
            }
            MultipartRefusal::Repeated { name } => {
                write!(f, "a part states {name} more than once (RFC 2045 §3)")
            }
            MultipartRefusal::ContentLength { stated, framed } => write!(
                f,
                "a part states Content-Length {stated:?} over {framed} framed bytes (RFC 2046 §5.1.1)"
            ),
            MultipartRefusal::OutsideBody => write!(f, "a range read lies outside the body"),
            MultipartRefusal::MultipartTransferEncoding { encoding } => write!(
                f,
                "a multipart body or part states Content-Transfer-Encoding {encoding:?}, not \
                 7bit, 8bit or binary (RFC 2045 §6.4)"
            ),
            MultipartRefusal::SdpTransferEncoding { encoding } => write!(
                f,
                "a session description body or part states Content-Transfer-Encoding \
                 {encoding:?}, not an identity encoding (RFC 2045 §6.2, RFC 5621 §3.2)"
            ),
            MultipartRefusal::ContentEncoding { coding } => write!(
                f,
                "states Content-Encoding {coding:?}, which the stack does not decode \
                 (RFC 3261 §8.2.3, §20.12)"
            ),
            MultipartRefusal::TooDeep { max } => {
                write!(f, "multipart bodies nest past {max} levels")
            }
        }
    }
}

impl std::error::Error for MultipartRefusal {}

#[cfg(test)]
mod tests {
    use super::super::entity::PartHead;
    use super::*;
    use crate::error::reason_key;

    fn head_refusal(block: &[u8]) -> String {
        let refused = PartHead::split(block, 0..block.len()).expect_err("the head does not read");
        reason_key(&refused.to_string())
    }

    /// A refusal counts under its rule alone: heads broken the same way under
    /// other names, values and offsets, and boundaries off form, share a key.
    #[test]
    fn a_refusal_counts_under_its_rule_alone() {
        assert_eq!(head_refusal(b"X-A: a\0b\r\n\r\n"), head_refusal(b"Other-Name: zzz\0\r\n\r\n"));
        assert_eq!(head_refusal(b"X B: 1\r\n\r\n"), head_refusal(b"Y Z: 22\r\n\r\n"));
        let at = |at| {
            let fault = DelimiterFault::NotWhole;
            reason_key(&MultipartRefusal::Delimiter { at, fault }.to_string())
        };
        assert_eq!(at(5), at(5000));
        let length = |stated: &str, framed| {
            let refused = MultipartRefusal::ContentLength { stated: stated.into(), framed };
            reason_key(&refused.to_string())
        };
        assert_eq!(length("2", 5), length("90", 7));
        let text = |at| reason_key(&MultipartRefusal::DiscardText { at }.to_string());
        assert_eq!(text(0), text(123));
        let form = |b: &str| {
            reason_key(&MultipartRefusal::BoundaryForm { boundary: b.into() }.to_string())
        };
        assert_eq!(form("b "), form(&"z".repeat(80)));
    }
}
