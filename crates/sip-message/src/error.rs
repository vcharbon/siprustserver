//! The parser's refusal of a message: why it was refused, the key that reason
//! is counted under, and what of a refused request can still be answered.

use std::fmt;

use crate::parser::custom::partial::RequestPartial;

mod reason_key;
pub(crate) mod reason_text;

pub use reason_key::reason_key;

/// A message the parser refused. `reason` names the first rule it broke.
/// `partial` holds what a response to a refused request echoes; it is present
/// only when that response can be built correctly (see [`RequestPartial`]).
/// `answer` is the response that answers a refused request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipParseError {
    pub reason: String,
    pub partial: Option<Box<RequestPartial>>,
    pub answer: RefusalAnswer,
}

/// The response that answers a refused request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RefusalAnswer {
    /// `400 Invalid Request` (RFC 3261 §8.2.6, §16.3).
    #[default]
    InvalidRequest,
    /// `415 Unsupported Media Type` stating `Accept-Encoding: identity`: the
    /// request's body is coded in an encoding the stack does not decode
    /// (RFC 3261 §8.2.3, §21.4.13).
    UnsupportedEncoding,
    /// `415 Unsupported Media Type` stating `Accept: application/sdp`: the
    /// request requires a session description under a disposition the stack
    /// does not serve for one (RFC 3261 §8.2.3, RFC 5621 §8.4).
    UnsupportedDisposition,
    /// `505 Version Not Supported`: the request line reads but for a SIP
    /// version other than 2.0 (RFC 3261 §21.5.6).
    UnsupportedVersion,
}

impl SipParseError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self { reason: reason.into(), partial: None, answer: RefusalAnswer::default() }
    }

    /// The same refusal, answered by `answer`.
    pub fn with_answer(self, answer: RefusalAnswer) -> Self {
        Self { answer, ..self }
    }

    /// What a response to the refused request echoes; `None` when no response
    /// can answer it.
    pub fn partial(&self) -> Option<&RequestPartial> {
        self.partial.as_deref()
    }

    /// The key this refusal is counted under: `reason` with the values it
    /// quotes left out ([`reason_key`]).
    pub fn reason_key(&self) -> String {
        reason_key(&self.reason)
    }
}

impl fmt::Display for SipParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SipParseError: {}", self.reason)
    }
}

impl std::error::Error for SipParseError {}
