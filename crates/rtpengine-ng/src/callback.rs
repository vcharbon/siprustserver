//! The relay's callback when it lets a session go on its own timer: an HTTP
//! `POST` whose body is an XML-RPC `teardown` call naming the session, as
//! rtpengine 26.3.1.5 writes it under `--xmlrpc-format=1`.
//!
//! The relay writes the session's name between a fixed prefix and a fixed
//! suffix, byte for byte, with no escape: a name holding `<`, `&` or
//! `</string>` gives a body that is not well-formed XML. The body is read
//! by that frame, never as XML: the name is every byte between the prefix
//! at the start and the suffix at the end.

/// The bytes before the session's name: an XML declaration, then a
/// `methodCall` of `teardown` opened to its one string parameter.
pub const PREFIX: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><methodCall><methodName>\
                            teardown</methodName><params><param><value><string>";

/// The bytes after the session's name: the parameter and the call closed,
/// no line end after them.
pub const SUFFIX: &[u8] = b"</string></value></param></params></methodCall>";

/// The longest session name read: the longest a B2BUA names a session,
/// `{ordinal}|{call_id}|{from_tag}#{mark}`, when its ordinal is the port's
/// instance, at most the cookie's longest tag ([`crate::cookie::MAX_TAG`]):
/// a Call-ID and a From-tag each as long as one header line of the
/// first-ingress bound leaves it
/// ([`sip_message::FirstIngressBound::DEFAULT`]), and a mark of one tag
/// ([`sip_ids::TAG_BYTES`]). A longer name's callback is refused as too
/// long.
pub const MAX_NAME: usize = crate::cookie::MAX_TAG
    + "|".len()
    + (HEADER_LINE - "i: ".len())
    + "|".len()
    + (HEADER_LINE - "f: ;tag=".len())
    + "#".len()
    + sip_ids::TAG_BYTES;

/// The longest header line a B2BUA takes in a request that opens a call.
const HEADER_LINE: usize = sip_message::FirstIngressBound::DEFAULT.header_length;

/// The longest body read: the frame and a name of [`MAX_NAME`] bytes.
pub const MAX_BODY: usize = PREFIX.len() + MAX_NAME + SUFFIX.len();

/// Why a body is not a callback naming a session.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallbackError {
    #[error("a body of {0} bytes, over {MAX_BODY}")]
    TooLong(usize),
    #[error("the body is not the teardown frame")]
    NotFramed,
    #[error("the session name is empty")]
    Empty,
    #[error("the session name is not UTF-8")]
    NotText,
}

/// The session `body` names: the bytes between [`PREFIX`] at its start and
/// [`SUFFIX`] at its end, 1 to [`MAX_NAME`] of them, UTF-8. A body longer
/// than [`MAX_BODY`] is refused by its length before any byte is read.
pub fn session_of(body: &[u8]) -> Result<&str, CallbackError> {
    if body.len() > MAX_BODY {
        return Err(CallbackError::TooLong(body.len()));
    }
    let name = body.strip_prefix(PREFIX).ok_or(CallbackError::NotFramed)?;
    let name = name.strip_suffix(SUFFIX).ok_or(CallbackError::NotFramed)?;
    if name.is_empty() {
        return Err(CallbackError::Empty);
    }
    std::str::from_utf8(name).map_err(|_| CallbackError::NotText)
}
