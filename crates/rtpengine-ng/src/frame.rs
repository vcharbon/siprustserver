//! The frame of every message: a cookie, one space, one bencode dictionary.
//! The relay answers a request under its cookie, and answers again from a
//! cache, without applying it, any request whose cookie it saw in its
//! window, whoever sends it.

use crate::bencode::{self, DecodeError, Dict};

/// The longest cookie a reply is read with.
pub const MAX_COOKIE: usize = 64;

/// Why a datagram is not a reply frame.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("no space after a cookie")]
    NoCookie,
    #[error("a cookie of {0} bytes, not 1 to {MAX_COOKIE} printable ones")]
    Cookie(usize),
    #[error("the body is no bencode value: {0}")]
    Body(DecodeError),
    #[error("the body is no dictionary")]
    NotDict,
}

/// A frame read: its cookie and its dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<'a> {
    pub cookie: &'a str,
    pub body: Dict<'a>,
}

/// The cookie of `datagram`, the bytes before its first space, when they
/// are 1 to [`MAX_COOKIE`] printable ASCII bytes.
pub fn cookie_of(datagram: &[u8]) -> Result<&str, FrameError> {
    let space = datagram.iter().take(MAX_COOKIE.saturating_add(1)).position(|b| *b == b' ');
    let length = match space {
        Some(length) => length,
        None if datagram.len() > MAX_COOKIE => return Err(FrameError::Cookie(datagram.len())),
        None => return Err(FrameError::NoCookie),
    };
    let cookie = datagram.get(..length).ok_or(FrameError::NoCookie)?;
    let printable = cookie.iter().all(|b| b.is_ascii_graphic());
    if cookie.is_empty() || !printable {
        return Err(FrameError::Cookie(length));
    }
    std::str::from_utf8(cookie).map_err(|_| FrameError::Cookie(length))
}

/// `datagram` read as a frame.
pub fn read(datagram: &[u8]) -> Result<Frame<'_>, FrameError> {
    read_passing(datagram, &[])
}

/// `datagram` read as a frame, the values of its body's keys `passed` read
/// for their form only ([`bencode::decode_passing`]).
pub fn read_passing<'a>(datagram: &'a [u8], passed: &[&str]) -> Result<Frame<'a>, FrameError> {
    read_passing_within(datagram, passed, &[])
}

/// `datagram` read as a frame as [`read_passing`] does, the keys `within` of every
/// dictionary its body holds passed over too ([`bencode::decode_passing_within`]).
pub fn read_passing_within<'a>(
    datagram: &'a [u8],
    passed: &[&str],
    within: &[&str],
) -> Result<Frame<'a>, FrameError> {
    let cookie = cookie_of(datagram)?;
    let body = datagram.get(cookie.len().saturating_add(1)..).ok_or(FrameError::NoCookie)?;
    match bencode::decode_passing_within(body, passed, within).map_err(FrameError::Body)? {
        bencode::Value::Dict(body) => Ok(Frame { cookie, body }),
        _ => Err(FrameError::NotDict),
    }
}

/// The datagram of `body` under `cookie`.
pub fn write(cookie: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(cookie.len().saturating_add(1).saturating_add(body.len()));
    out.extend_from_slice(cookie.as_bytes());
    out.push(b' ');
    out.extend_from_slice(body);
    out
}
