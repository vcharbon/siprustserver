//! `X-Siprust-Outside`: what the front proxy and a worker state on each message between
//! them of the connection it came on or is for, which only the proxy holds.
//!
//! ```text
//! X-Siprust-Outside: tls/198.51.100.1:5061;peer=carrier.example.com
//! ```
//!
//! The value names the address peers reach the proxy at, then parameters, their values
//! percent-encoded. It is believed where the two nodes speak to each other and nowhere
//! else, so [`stamp`] first removes every line of that name a peer may have written, and
//! [`take`] removes the one it reads: no peer states one, and none reaches a peer.
#![deny(clippy::arithmetic_side_effects)]

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::ops::Range;

use bytes::Bytes;

use crate::param_codec::{decode_param, encode_param_but};
use crate::stream::head_of_whole;
use crate::transport::Transport;

/// The wire name of the header.
pub const X_SIPRUST_OUTSIDE: &str = "X-Siprust-Outside";

/// The bytes of an address a value holds as they are.
const OF_AN_ADDRESS: &[u8] = b":[]";

/// One value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outside {
    /// Over TCP or TLS.
    pub transport: Transport,
    pub address: SocketAddr,
    /// Names, in small letters, and their values, any text; a name may repeat.
    pub params: Vec<(String, String)>,
}

/// Why a message carries no [`Outside`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotCarried {
    /// A connection would not give the message back as it is.
    Unframed,
    /// Not one line of [`X_SIPRUST_OUTSIDE`], the first of the message.
    NotOne,
    /// A value that does not read.
    Unread,
}

impl Outside {
    /// Nothing of a parameter's value ends it, or the line.
    fn header_value(&self) -> String {
        let transport = self.transport.in_via().to_ascii_lowercase();
        let mut value = format!("{transport}/{}", self.address);
        for (name, text) in &self.params {
            let _ = write!(value, ";{name}={}", encode_param_but(text, OF_AN_ADDRESS));
        }
        value
    }

    fn read(value: &str) -> Option<Self> {
        let mut parts = crate::whitespace::trim(value).split(';');
        let (transport, address) = parts.next()?.split_once('/')?;
        let transport = transport.parse::<Transport>().ok().filter(|over| over.is_reliable())?;
        let address = address.parse().ok()?;
        let param = |part: &str| {
            let (name, text) = part.split_once('=')?;
            Some((name.to_ascii_lowercase(), decode_param(text)))
        };
        Some(Self { transport, address, params: parts.map(param).collect::<Option<_>>()? })
    }
}

/// `message` stating `outside` and nothing else of that name, as its first header line.
/// Refused where a connection would not give back exactly it.
pub fn stamp(message: &[u8], outside: &Outside) -> Result<Bytes, NotCarried> {
    let head = Head::of(message).ok_or(NotCarried::Unframed)?;
    let value = outside.header_value();
    let line = format!("{X_SIPRUST_OUTSIDE}: {value}\r\n");
    let mut stamped = Vec::with_capacity(message.len().saturating_add(line.len()));
    let (start, rest) = message.split_at_checked(head.start_line).ok_or(NotCarried::Unframed)?;
    stamped.extend_from_slice(start);
    stamped.extend_from_slice(line.as_bytes());
    without(rest, &head.stated, head.start_line, &mut stamped);
    Ok(stamped.into())
}

/// What `message`, which a connection gave, states, and the message without it. Refused
/// unless its first header line states it, unfolded, and no other does.
pub fn take(message: &[u8]) -> Result<(Outside, Bytes), NotCarried> {
    let head = Head::of(message).ok_or(NotCarried::Unframed)?;
    let [stated] = head.stated.as_slice() else { return Err(NotCarried::NotOne) };
    if stated.start != head.start_line {
        return Err(NotCarried::NotOne);
    }
    let line = message.get(stated.clone()).and_then(|line| std::str::from_utf8(line).ok());
    let line = line.and_then(|line| line.strip_suffix("\r\n")).filter(|line| !line.contains('\n'));
    let value = line.and_then(|line| line.split_once(':')).map(|(_, value)| value);
    let outside = value.and_then(Outside::read).ok_or(NotCarried::Unread)?;
    let mut rest = Vec::with_capacity(message.len());
    without(message, &head.stated, 0, &mut rest);
    Ok((outside, rest.into()))
}

/// Puts `bytes`, which start at `at` of their message, in `out` but for `cut`, ranges of
/// that message in order.
fn without(bytes: &[u8], cut: &[Range<usize>], at: usize, out: &mut Vec<u8>) {
    let mut from = at;
    let within = |range: Range<usize>| {
        let range = range.start.saturating_sub(at)..range.end.saturating_sub(at);
        bytes.get(range).unwrap_or_default()
    };
    for range in cut {
        out.extend_from_slice(within(from..range.start));
        from = range.end;
    }
    out.extend_from_slice(within(from..at.saturating_add(bytes.len())));
}

/// Where the head of a message holds the lines of [`X_SIPRUST_OUTSIDE`].
struct Head {
    /// The length of the start line, its line end included.
    start_line: usize,
    /// Each such line with the ones that fold into it, in order.
    stated: Vec<Range<usize>>,
}

impl Head {
    /// `None` where a connection would not give back exactly `message`, or its first
    /// header line folds into its start line.
    fn of(message: &[u8]) -> Option<Self> {
        let head = message.get(..head_of_whole(message)?)?;
        let mut lines = head.split_inclusive(|&byte| byte == b'\n');
        let start_line = lines.next()?.len();
        let mut stated: Vec<Range<usize>> = Vec::new();
        let (mut at, mut in_stated) = (start_line, false);
        for line in lines {
            let end = at.checked_add(line.len())?;
            let folds = matches!(line.first(), Some(b' ' | b'\t'));
            if folds && at == start_line {
                return None;
            }
            in_stated = if folds { in_stated } else { names_it(line) };
            match stated.last_mut() {
                Some(last) if folds && in_stated => last.end = end,
                _ if in_stated => stated.push(at..end),
                _ => {}
            }
            at = end;
        }
        Some(Self { start_line, stated })
    }
}

fn names_it(line: &[u8]) -> bool {
    let name = line.split(|&byte| byte == b':').next().unwrap_or_default();
    crate::whitespace::trim_bytes(name).eq_ignore_ascii_case(X_SIPRUST_OUTSIDE.as_bytes())
}

#[cfg(test)]
#[path = "outside_tests.rs"]
mod tests;
