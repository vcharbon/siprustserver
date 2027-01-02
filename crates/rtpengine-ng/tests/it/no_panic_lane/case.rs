//! One case of the NG reply lane and its fuzz target: a relay's datagram
//! read as the port reads it, the frame and then every typed reply of the
//! body, the frame again with a release's keys passed over, and the bytes
//! from the first `d` on decoded alone, so a mutation that breaks the
//! cookie still reaches the decoder.

use rtpengine_ng::bencode::{self, DecodeError};
use rtpengine_ng::frame::{self, FrameError};
use rtpengine_ng::heard::{self, Heard};
use rtpengine_ng::reply::{self, Outcome, ReplyError, Statistics};
use rtpengine_ng::secured::{self, Described};
use rtpengine_ng::webrtc::{self, Granted};

/// A reply's outcome, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    Ok(Option<String>),
    Error(String),
    LoadLimit(String),
    Pong,
}

impl From<Outcome<'_>> for Said {
    fn from(outcome: Outcome<'_>) -> Self {
        match outcome {
            Outcome::Ok { warning } => Said::Ok(warning.map(str::to_owned)),
            Outcome::Error(reason) => Said::Error(reason.to_owned()),
            Outcome::LoadLimit(message) => Said::LoadLimit(message.to_owned()),
            Outcome::Pong => Said::Pong,
        }
    }
}

/// What each reader gave of one datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The cookie the frame states.
    pub cookie: Result<String, FrameError>,
    /// The frame's body read; `None` past a frame that does not read.
    pub body: Option<Body>,
    /// The frame read with a release's statistics passed over: whether they
    /// were.
    pub passed: Result<bool, FrameError>,
    /// The bytes from the first `d` on, decoded as one value.
    pub bare: Result<(), DecodeError>,
}

/// What each typed reply gave of a frame's body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    pub outcome: Result<Said, ReplyError>,
    pub port: Result<u16, ReplyError>,
    pub described: Result<Described, ReplyError>,
    pub granted: Result<Granted, ReplyError>,
    pub names: Result<Vec<String>, ReplyError>,
    pub statistics: Result<Statistics, ReplyError>,
    pub has_statistics: bool,
    pub heard: (Option<Heard>, Option<Heard>),
}

/// `datagram` through every reader the port has.
pub fn case(datagram: &[u8]) -> Read {
    let cookie = frame::cookie_of(datagram).map(str::to_owned);
    let body = frame::read(datagram).ok().map(|frame| Body {
        outcome: reply::outcome(&frame.body).map(Said::from),
        port: reply::granted_port(&frame.body),
        described: secured::described(&frame.body),
        granted: webrtc::granted(&frame.body),
        names: reply::names(&frame.body),
        statistics: reply::statistics(&frame.body),
        has_statistics: reply::has_statistics(&frame.body),
        heard: heard::heard(&frame.body),
    });
    let passed = reply::read_passing(datagram, reply::STATISTICS_PASSED)
        .map(|frame| reply::statistics_passed(&frame.body));
    let start = datagram.iter().position(|b| *b == b'd').unwrap_or(0);
    let bare = bencode::decode(datagram.get(start..).unwrap_or_default()).map(|_| ());
    Read { cookie, body, passed, bare }
}
