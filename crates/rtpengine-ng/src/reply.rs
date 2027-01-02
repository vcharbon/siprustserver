//! The replies a media port reads: the outcome every reply states, the
//! relay port an `offer` or `answer` describes, the names a `list` gives,
//! and the statistics of a `query` or a `delete`. Unknown keys are passed
//! over; every key read has its type checked.

use crate::bencode::{Dict, Passed, Value};
use crate::frame::{self, Frame, FrameError};
use crate::request::{CALLEE_TAG, CALLER_TAG};

/// The reason an `answer` or a `query` of a call-id the relay holds no call
/// of is refused with, exact, as rtpengine 26.3.1.5 words it.
pub const UNKNOWN_CALL: &str = "Unknown call-id";

/// The warning a `delete` of a call-id or a tag the relay holds no call of
/// is answered with, exact, as rtpengine 26.3.1.5 words it. The relay also
/// gives it for a held call under a tag it does not know.
pub const NOT_FOUND: &str = "Call-ID not found or tags didn't match";

/// Why a reply does not read as the reply expected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReplyError {
    #[error("no key {0:?}")]
    Missing(&'static str),
    #[error("the key {0:?} has the wrong type")]
    Malformed(&'static str),
    #[error("result {0:?} is none the protocol states")]
    Result(String),
    #[error("the description states no audio stream on a port other than 0")]
    NoStream,
    #[error("the WebRTC side's description does not read: {0}")]
    Webrtc(sip_message::sdp_webrtc::Refused),
    #[error("the WebRTC side has no host candidate at its port")]
    NoCandidate,
}

/// `text`, the relay's words, up to the key (RFC 4568 §6.1) or the ICE
/// password (RFC 8839 §5.4) they quote.
fn quoting_no_key(text: &str) -> &str {
    let quoted = |name: &[u8]| {
        let mut at = text.as_bytes().windows(name.len());
        at.position(|at| at.eq_ignore_ascii_case(name))
    };
    let key = [b"inline:".as_slice(), b"ice-pwd:"].into_iter().filter_map(quoted).min();
    key.and_then(|at| text.get(..at)).unwrap_or(text)
}

/// What a reply states of its request. Its texts are the relay's, cut where
/// they quote a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome<'a> {
    /// The request was applied, with a warning when one is given.
    Ok { warning: Option<&'a str> },
    /// The request was refused; the reason.
    Error(&'a str),
    /// The relay is at a load limit; its message.
    LoadLimit(&'a str),
    /// The answer to a `ping`.
    Pong,
}

/// The outcome `body` states.
pub fn outcome<'a>(body: &Dict<'a>) -> Result<Outcome<'a>, ReplyError> {
    let result = text(body, "result")?;
    match result {
        "ok" => Ok(Outcome::Ok { warning: told(body, "warning")? }),
        "error" => Ok(Outcome::Error(told(body, "error-reason")?.unwrap_or(""))),
        "load limit" => Ok(Outcome::LoadLimit(told(body, "message")?.unwrap_or(""))),
        "pong" => Ok(Outcome::Pong),
        other => Err(ReplyError::Result(quoting_no_key(other).to_owned())),
    }
}

/// The relay port the description of `body`'s `sdp` states: its first
/// audio stream on a port other than 0. The address it states is not read:
/// a placeholder's reply states the unspecified address.
pub fn granted_port(body: &Dict<'_>) -> Result<u16, ReplyError> {
    let sdp = body.get("sdp").ok_or(ReplyError::Missing("sdp"))?;
    let sdp = sdp.as_bytes().ok_or(ReplyError::Malformed("sdp"))?;
    let doc = sip_message::parse_sdp_body(sdp).ok_or(ReplyError::NoStream)?;
    let stream = doc.media.iter().find(|media| {
        media.r#type.eq_ignore_ascii_case("audio") && media.port.is_some_and(|port| port != 0)
    });
    let port = stream.and_then(|media| media.port).ok_or(ReplyError::NoStream)?;
    u16::try_from(port).map_err(|_| ReplyError::NoStream)
}

/// The highest `list` limit whose whole reply the reader reads: a reply of
/// one name less, beside its dictionary, its `calls` key and list, its
/// `result` and a `warning` (7 values), holds [`crate::bencode::MAX_ITEMS`]
/// values at most.
pub const LIST_LIMIT_MAX: u32 = 4_090;

/// The call-ids `body`'s `calls` names.
pub fn names(body: &Dict<'_>) -> Result<Vec<String>, ReplyError> {
    let calls = body.get("calls").ok_or(ReplyError::Missing("calls"))?;
    let calls = calls.as_list().ok_or(ReplyError::Malformed("calls"))?;
    let mut names = Vec::with_capacity(calls.len());
    for call in calls {
        names.push(call.as_text().ok_or(ReplyError::Malformed("calls"))?.to_owned());
    }
    Ok(names)
}

/// Datagrams and their bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Count {
    pub packets: u64,
    pub bytes: u64,
}

impl Count {
    pub(crate) fn add(&mut self, other: Count) {
        self.packets = self.packets.saturating_add(other.packets);
        self.bytes = self.bytes.saturating_add(other.bytes);
    }
}

/// What one side's tag carried, over its streams, RTP and RTCP together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TagStatistics {
    /// What the relay received from the side's party (`stats`).
    pub received: Count,
    /// What the relay sent to the side's party (`stats_out`).
    pub sent: Count,
    /// What the relay received from the side's party and refused: a source
    /// other than the party's stated one, among them.
    pub errors: u64,
    /// The latest `last packet` of its streams, in UNIX seconds: the last datagram
    /// of the side's party, or the last offer or answer and the making of a stream,
    /// which set it too. `None` where no stream states one.
    pub last_packet: Option<i64>,
}

/// What a session carried, side by side; `None`: no tag of that side.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Statistics {
    pub caller: Option<TagStatistics>,
    pub callee: Option<TagStatistics>,
}

/// The keys of a `delete` or `query` reply a port does not read: the
/// relay's table of the SSRCs it saw, one entry for every source a party
/// sends from.
pub const NOT_READ: &[&str] = &["SSRC"];

/// The keys of the SSRCs a `delete` or `query` reply lists in its tags that a port
/// does not read: the history of an SSRC's quality.
const HISTORY: &[&str] = &["MOS progression", "lowest MOS", "highest MOS"];

/// The frame of a `delete` or `query` reply, the keys `passed` of its body passed
/// over, and with them each SSRC's history.
pub fn read_passing<'a>(raw: &'a [u8], passed: &[&str]) -> Result<Frame<'a>, FrameError> {
    frame::read_passing_within(raw, passed, HISTORY)
}

/// The keys of a `delete` reply passed over when its statistics hold more
/// values than the reader reads: [`NOT_READ`] and the statistics.
pub const STATISTICS_PASSED: &[&str] = &["SSRC", "tags"];

/// Whether `body` carries statistics: a `tags` dictionary.
pub fn has_statistics(body: &Dict<'_>) -> bool {
    body.get("tags").is_some()
}

/// Whether `body`'s statistics, a dictionary, were passed over
/// ([`STATISTICS_PASSED`]).
pub fn statistics_passed(body: &Dict<'_>) -> bool {
    body.get("tags") == Some(&Value::Passed(Passed::Dict))
}

/// The statistics of `body`'s `tags`, the caller's tag and the callee's.
pub fn statistics(body: &Dict<'_>) -> Result<Statistics, ReplyError> {
    let tags = body.get("tags").ok_or(ReplyError::Missing("tags"))?;
    let tags = tags.as_dict().ok_or(ReplyError::Malformed("tags"))?;
    let mut statistics = Statistics::default();
    for (tag, value) in tags.entries() {
        let side = match *tag {
            t if t == CALLER_TAG.as_bytes() => &mut statistics.caller,
            t if t == CALLEE_TAG.as_bytes() => &mut statistics.callee,
            _ => continue,
        };
        let tag = value.as_dict().ok_or(ReplyError::Malformed("tags"))?;
        *side = Some(tag_statistics(tag)?);
    }
    Ok(statistics)
}

fn tag_statistics(tag: &Dict<'_>) -> Result<TagStatistics, ReplyError> {
    let mut total = TagStatistics::default();
    let Some(medias) = tag.get("medias") else {
        return Ok(total);
    };
    for media in medias.as_list().ok_or(ReplyError::Malformed("medias"))? {
        let media = media.as_dict().ok_or(ReplyError::Malformed("medias"))?;
        let Some(streams) = media.get("streams") else {
            continue;
        };
        for stream in streams.as_list().ok_or(ReplyError::Malformed("streams"))? {
            let stream = stream.as_dict().ok_or(ReplyError::Malformed("streams"))?;
            let (received, errors) = count(stream, "stats")?;
            let (sent, _) = count(stream, "stats_out")?;
            total.received.add(received);
            total.sent.add(sent);
            total.errors = total.errors.saturating_add(errors);
            let last = stream.get("last packet").map(|v| v.as_int());
            match last {
                Some(None) => return Err(ReplyError::Malformed("last packet")),
                Some(Some(second)) if second > 0 => {
                    total.last_packet = Some(total.last_packet.map_or(second, |l| l.max(second)));
                }
                Some(Some(_)) | None => {}
            }
        }
    }
    Ok(total)
}

/// The count of `stream`'s `key` and its errors; zero where it is absent.
fn count(stream: &Dict<'_>, key: &'static str) -> Result<(Count, u64), ReplyError> {
    let Some(stats) = stream.get(key) else {
        return Ok((Count::default(), 0));
    };
    let stats = stats.as_dict().ok_or(ReplyError::Malformed(key))?;
    let field = |name| match stats.get(name) {
        None => Ok(0),
        Some(value) => {
            value.as_int().and_then(|n| u64::try_from(n).ok()).ok_or(ReplyError::Malformed(key))
        }
    };
    Ok((Count { packets: field("packets")?, bytes: field("bytes")? }, field("errors")?))
}

/// The text of `key`, cut where it quotes a key.
fn told<'a>(body: &Dict<'a>, key: &'static str) -> Result<Option<&'a str>, ReplyError> {
    Ok(optional_text(body, key)?.map(quoting_no_key))
}

fn text<'a>(body: &Dict<'a>, key: &'static str) -> Result<&'a str, ReplyError> {
    optional_text(body, key)?.ok_or(ReplyError::Missing(key))
}

fn optional_text<'a>(body: &Dict<'a>, key: &'static str) -> Result<Option<&'a str>, ReplyError> {
    match body.get(key) {
        None => Ok(None),
        Some(Value::Bytes(bytes)) => {
            std::str::from_utf8(bytes).map(Some).map_err(|_| ReplyError::Malformed(key))
        }
        Some(_) => Err(ReplyError::Malformed(key)),
    }
}
