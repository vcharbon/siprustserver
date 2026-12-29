//! Messages out of a byte stream (RFC 3261 §18.3, §7.5): [`StreamSplitter`]
//! takes the bytes a TCP or TLS connection delivers, in whatever pieces, and
//! gives back one whole message at a time.
//!
//! A framing error is final: past it nothing tells where the next message
//! starts, so the splitter answers the same [`StreamError`] for ever and its
//! connection is closed (RFC 4475 §3.1.2.3).
//!
//! The splitter reads the head's line ends and its `Content-Length`, nothing
//! else. A parser set to [`Framing::Stream`] reads that header again and refuses
//! a message whose declared length is not the length it was split at: a reader
//! of a connection's messages is given such a parser, so a header the two would
//! read apart never frames a message.
//!
//! [`Framing::Stream`]: crate::parser::Framing::Stream
#![deny(clippy::arithmetic_side_effects)]

use std::fmt;
use std::ops::ControlFlow::{Break, Continue};

use bytes::Bytes;

use crate::cursor::{walk, NoProgress};
use crate::header::HeaderName;

const CR: u8 = b'\r';
const LF: u8 = b'\n';

/// A keepalive is two CRLFs in a row (RFC 5626 §4.4.1).
const CRLFS_OF_A_PING: usize = 2;

/// What a stream holds between two framing decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamItem {
    /// One message, from its start line to its body's last byte, in a buffer
    /// of its own.
    Message(Bytes),
    /// A double CRLF between messages: a keepalive its receiver answers with a
    /// single CRLF (RFC 5626 §4.4.1).
    Ping,
}

/// Why a stream can no longer be split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// A CR or an LF alone in a head or between messages.
    BareLineBreak,
    /// A head with no `Content-Length` (RFC 3261 §18.3).
    NoContentLength,
    /// A `Content-Length` that is no `1*DIGIT`.
    BadContentLength,
    /// A second `Content-Length` line, whatever its value.
    RepeatedContentLength,
    /// A message past the splitter's bound, by its head or by its declared
    /// length.
    TooLong,
    /// A read that moved no byte on.
    Stalled,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BareLineBreak => "a CR or LF alone in a message head",
            Self::NoContentLength => "no Content-Length on a stream",
            Self::BadContentLength => "a Content-Length that is no number",
            Self::RepeatedContentLength => "a repeated Content-Length",
            Self::TooLong => "a message past the length bound",
            Self::Stalled => "a reader made no progress",
        })
    }
}

impl std::error::Error for StreamError {}

impl From<NoProgress> for StreamError {
    fn from(_: NoProgress) -> Self {
        Self::Stalled
    }
}

/// Splits one connection's bytes into messages.
///
/// It holds at most one incomplete message and what followed it in the last
/// [`push`](Self::push): a caller that takes every item before it pushes again
/// bounds the buffer by the message bound plus one read. Each byte of a head
/// is searched once, however finely the stream is cut.
#[derive(Debug)]
pub struct StreamSplitter {
    max_message: usize,
    buf: Vec<u8>,
    /// Where the bytes not yet given back start in `buf`.
    taken: usize,
    state: State,
}

/// Every position is counted from the first byte not yet given back.
#[derive(Debug, Clone, Copy)]
enum State {
    /// Before a start line; `crlf` when one CRLF was skipped since the last
    /// item.
    Between { crlf: bool },
    /// In a head: the line being read starts at `line`, and no line end lies
    /// before `searched`.
    Head { line: usize, searched: usize },
    /// The head is read: the message is the next `len` bytes.
    Body { len: usize },
    /// The stream cannot be split any further.
    Failed(StreamError),
}

/// Where a head's search stopped.
enum HeadEnd {
    At(usize),
    Unfinished { line: usize, searched: usize },
}

impl StreamSplitter {
    /// A splitter that refuses a message longer than `max_message` bytes, its
    /// head and body together.
    pub fn new(max_message: usize) -> Self {
        Self { max_message, buf: Vec::new(), taken: 0, state: State::Between { crlf: false } }
    }

    /// Takes the next bytes of the stream. Dropped once the stream has failed.
    pub fn push(&mut self, bytes: &[u8]) {
        if matches!(self.state, State::Failed(_)) {
            return;
        }
        if self.taken > 0 {
            self.buf = self.rest().to_vec();
            self.taken = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// Whether a message has started and is not whole yet: what a caller's
    /// bound on a message's time runs on. Meaningful once
    /// [`next_item`](Self::next_item) has answered `None`.
    pub fn mid_message(&self) -> bool {
        matches!(self.state, State::Head { .. } | State::Body { .. })
    }

    /// The next item, `None` when it needs more bytes.
    pub fn next_item(&mut self) -> Result<Option<StreamItem>, StreamError> {
        let item = self.advance();
        if let Err(error) = item {
            self.state = State::Failed(error);
            self.buf = Vec::new();
            self.taken = 0;
        }
        item
    }

    fn rest(&self) -> &[u8] {
        self.buf.get(self.taken..).unwrap_or_default()
    }

    fn advance(&mut self) -> Result<Option<StreamItem>, StreamError> {
        for _ in 0..CRLFS_OF_A_PING {
            if self.skip_line_end()? {
                return Ok(Some(StreamItem::Ping));
            }
        }
        if let State::Head { line, searched } = self.state {
            self.read_head(line, searched)?;
        }
        match self.state {
            State::Body { len } => Ok(self.take(len)),
            State::Failed(error) => Err(error),
            State::Between { .. } | State::Head { .. } => Ok(None),
        }
    }

    /// Between messages, skips one CRLF (RFC 3261 §7.5) or enters the head at
    /// any other byte. `true` at the second CRLF in a row.
    fn skip_line_end(&mut self) -> Result<bool, StreamError> {
        let State::Between { crlf } = self.state else { return Ok(false) };
        match self.rest() {
            [] | [CR] => Ok(false),
            [CR, LF, ..] => {
                self.taken = self.taken.saturating_add(2);
                self.state = State::Between { crlf: !crlf };
                Ok(crlf)
            }
            [CR | LF, ..] => Err(StreamError::BareLineBreak),
            _ => {
                self.state = State::Head { line: 0, searched: 0 };
                Ok(false)
            }
        }
    }

    /// Reads on from where the last search stopped, and past the empty line
    /// states the message's length. It looks at no byte past the bound, so how
    /// the stream is cut changes no refusal.
    fn read_head(&mut self, line: usize, searched: usize) -> Result<(), StreamError> {
        let rest = self.rest();
        let rest = rest.get(..self.max_message).unwrap_or(rest);
        self.state = match head_end(rest, line, searched)? {
            HeadEnd::Unfinished { .. } if rest.len() == self.max_message => {
                return Err(StreamError::TooLong)
            }
            HeadEnd::Unfinished { line, searched } => State::Head { line, searched },
            HeadEnd::At(end) => {
                let head = rest.get(..end).unwrap_or_default();
                let len = end
                    .checked_add(declared_length(head)?)
                    .filter(|&len| len <= self.max_message)
                    .ok_or(StreamError::TooLong)?;
                State::Body { len }
            }
        };
        Ok(())
    }

    /// The next `len` bytes as a message, once all are there, copied out so
    /// that a kept message holds no other message's bytes.
    fn take(&mut self, len: usize) -> Option<StreamItem> {
        let message = Bytes::copy_from_slice(self.rest().get(..len)?);
        self.taken = self.taken.saturating_add(len);
        self.state = State::Between { crlf: false };
        Some(StreamItem::Message(message))
    }
}

/// The length of the head of `message`, its empty line included, where a
/// [`StreamSplitter`] gives back exactly `message` and nothing else.
pub(crate) fn head_of_whole(message: &[u8]) -> Option<usize> {
    if matches!(message.first(), None | Some(&(CR | LF))) {
        return None;
    }
    let Ok(HeadEnd::At(end)) = head_end(message, 0, 0) else { return None };
    let (head, body) = message.split_at_checked(end)?;
    (declared_length(head).ok()? == body.len()).then_some(end)
}

/// The end of the head `buf` starts with, the empty line included, searched
/// from byte `searched` on.
fn head_end(buf: &[u8], line: usize, searched: usize) -> Result<HeadEnd, StreamError> {
    let mut line = line;
    walk(buf, searched, |from| {
        let rest = buf.get(from..).unwrap_or_default();
        let Some(at) = memchr::memchr2(CR, LF, rest).and_then(|i| from.checked_add(i)) else {
            return Break(Ok(HeadEnd::Unfinished { line, searched: buf.len() }));
        };
        match buf.get(at..).unwrap_or_default() {
            [CR] => Break(Ok(HeadEnd::Unfinished { line, searched: at })),
            [CR, LF, ..] => {
                let next = at.saturating_add(2);
                if at == line {
                    return Break(Ok(HeadEnd::At(next)));
                }
                line = next;
                Continue(next)
            }
            _ => Break(Err(StreamError::BareLineBreak)),
        }
    })?
}

/// The body length the header lines of `head` declare, its start line aside. A
/// folded value is read as one (RFC 3261 §7.3.1).
fn declared_length(head: &[u8]) -> Result<usize, StreamError> {
    let mut declared = None;
    let mut in_length = false;
    let mut value = Vec::new();
    for line in head.split(|&b| b == LF).skip(1) {
        let line = line.strip_suffix(&[CR]).unwrap_or(line);
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if in_length {
                value.push(b' ');
                value.extend_from_slice(line);
            }
            continue;
        }
        if in_length {
            declared = Some(number(&value)?);
        }
        in_length = false;
        let named = memchr::memchr(b':', line).and_then(|colon| line.split_at_checked(colon));
        let Some((name, stated)) = named else { continue };
        if !names_content_length(name) {
            continue;
        }
        if declared.is_some() {
            return Err(StreamError::RepeatedContentLength);
        }
        in_length = true;
        value = stated.get(1..).unwrap_or_default().to_vec();
    }
    declared.ok_or(StreamError::NoContentLength)
}

/// Whether `name`, the space before its colon aside, names the length in its
/// long or its compact form.
fn names_content_length(name: &[u8]) -> bool {
    std::str::from_utf8(name)
        .is_ok_and(|name| HeaderName::ContentLength.matches(crate::whitespace::trim_end(name)))
}

/// A `1*DIGIT` value, the space around it aside. One past `usize` is past any
/// bound.
fn number(value: &[u8]) -> Result<usize, StreamError> {
    let digits = crate::whitespace::trim_bytes(value);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(StreamError::BadContentLength);
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or(StreamError::TooLong)
}

#[cfg(test)]
mod tests;
