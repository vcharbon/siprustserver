//! Why a multipart body does not read (RFC 2045, RFC 2046 §5.1): each
//! refusal names the rule the body breaks. Every value it quotes is written
//! as a debug string, so a refusal's reason key holds its rule alone.

use std::fmt;

/// Why [`Multipart::read`](super::Multipart::read) refused a body.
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
    /// The line starting at byte `at` of the outermost body read starts with
    /// `--` and the boundary and is
    /// neither a delimiter nor the close delimiter, or shares its CRLF with
    /// the delimiter before it.
    NotADelimiter { at: usize },
    /// No close delimiter ends the body.
    NoClose,
    /// A line of a part's head is no field: `reason` says why.
    HeadLine { reason: String },
    /// A part states a field it may state once (`Content-Type`,
    /// `Content-Disposition`, `Content-Transfer-Encoding`, `Content-ID`) more
    /// than once.
    Repeated { name: &'static str },
    /// A `multipart/…` part states a `Content-Transfer-Encoding` other than
    /// `7bit`, `8bit` or `binary`.
    MultipartTransferEncoding { encoding: String },
    /// An `application/sdp` part states a `Content-Transfer-Encoding` other
    /// than an identity one, `7bit`, `8bit` or `binary`.
    SdpTransferEncoding { encoding: String },
    /// A body or part the stack reads states a `Content-Encoding` other than
    /// `identity`, which the stack does not decode. A request refused for it
    /// is answered `415` (RFC 3261 §8.2.3).
    ContentEncoding { coding: String },
    /// Multipart bodies nest past `max` levels, the outermost included.
    TooDeep { max: usize },
}

impl MultipartRefusal {
    /// Whether the refusal is of an encoding the stack does not decode, the
    /// one a request is answered `415 Unsupported Media Type` for.
    pub fn is_encoding(&self) -> bool {
        matches!(self, MultipartRefusal::ContentEncoding { .. })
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
            MultipartRefusal::NotADelimiter { at } => write!(
                f,
                "the line at byte {at} starts with `--` and the boundary and is no delimiter \
                 line of its own (RFC 2046 §5.1.1)"
            ),
            MultipartRefusal::NoClose => {
                write!(f, "no close delimiter ends the multipart body (RFC 2046 §5.1.1)")
            }
            MultipartRefusal::HeadLine { reason } => {
                write!(f, "a part header line is no field: {reason:?} (RFC 2045 §3, RFC 2046 §5.1)")
            }
            MultipartRefusal::Repeated { name } => {
                write!(f, "a part states {name} more than once (RFC 2045 §3)")
            }
            MultipartRefusal::MultipartTransferEncoding { encoding } => write!(
                f,
                "a multipart part states Content-Transfer-Encoding {encoding:?}, not 7bit, 8bit \
                 or binary (RFC 2045 §6.4)"
            ),
            MultipartRefusal::SdpTransferEncoding { encoding } => write!(
                f,
                "an application/sdp part states Content-Transfer-Encoding {encoding:?}, not an \
                 identity encoding (RFC 2045 §6.2, RFC 5621 §3.2)"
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
