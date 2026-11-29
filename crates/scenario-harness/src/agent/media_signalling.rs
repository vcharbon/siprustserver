//! What a run's SIP negotiated for its media, as the media rules read it:
//! one session per Call-ID, its offers with their outcomes
//! ([`Rounds`](super::media_rounds::Rounds)), a description per session
//! description its messages carry (the first audio stream of each), and
//! how the session ended.

use std::collections::BTreeMap;

use rtp_rules::{Carried, Description, Direction, Ending, Format, Formats, Signalling};
use rtp_wire::PayloadType;
use sip_message::sdp_doc::SdpDirection;
use sip_message::sdp_stream::{first_audio_stream, StatedStream};
use sip_message::sniff;
use sip_net_testkit::RecordedSipEntry;

use super::media_messages::{messages, Message};
use super::media_rounds::Rounds;

/// The sessions `entries` negotiate, and the formats their `rtpmap`s bind;
/// `None` when no message carries a session description, so a run with no
/// signalling of its media runs no rule against it.
pub(super) fn negotiated(entries: &[RecordedSipEntry]) -> Option<(Signalling, Formats)> {
    let mut calls: BTreeMap<String, Call> = BTreeMap::new();
    let mut formats = Formats::rfc3551();
    let mut described = false;
    for message in messages(entries) {
        let Some(call_id) = sniff::call_id(message.raw) else { continue };
        let call = calls.entry(call_id).or_default();
        let stream = stated(message.raw);
        if let Some(stream) = &stream {
            formats = bound(formats, stream);
            described = true;
        }
        call.rounds.feed(&message, stream.map(|s| description(&message, s)));
        call.end(&message);
    }
    let sessions = calls
        .into_values()
        .map(|call| {
            let mut session = call.rounds.session;
            session.ended = call.bye.or(call.failed);
            session
        })
        .filter(|s| !s.exchanges.is_empty())
        .collect();
    described.then_some((Signalling { sessions }, formats))
}

/// One Call-ID: its offers and their outcomes, its first BYE, and the
/// failure final that ended it before any 2xx to an INVITE, until a later
/// initial INVITE retries it (RFC 3261 §8.1.3.5, §22.2: the retry keeps the
/// Call-ID) or a 2xx answers it on another branch (§13.2.1, §16.7).
#[derive(Default)]
struct Call {
    rounds: Rounds,
    answered: bool,
    bye: Option<Ending>,
    failed: Option<Ending>,
}

impl Call {
    /// How `message` ends the call, or carries it on.
    fn end(&mut self, message: &Message<'_>) {
        let raw = message.raw;
        let ending = |by: String| Ending { by, at: message.at };
        let method = sniff::req_method(raw);
        match method.as_deref() {
            Some("BYE") if self.bye.is_none() => self.bye = Some(ending(sniff::from_tag(raw))),
            Some("INVITE") if sniff::to_tag(raw).is_empty() => self.failed = None,
            _ => {}
        }
        let invite = sniff::cseq_method_token(raw).as_deref() == Some("INVITE");
        match sniff::resp_status(raw) {
            Some(status) if invite && (200..300).contains(&status) => {
                self.answered = true;
                self.failed = None;
            }
            Some(status) if invite && status >= 300 && !self.answered => {
                self.failed = Some(ending(sniff::to_tag(raw)));
            }
            _ => {}
        }
    }
}

/// The first audio stream of `raw`'s session description, when it carries
/// one.
fn stated(raw: &[u8]) -> Option<StatedStream> {
    if !sniff::content_type_is(raw, "application/sdp") {
        return None;
    }
    first_audio_stream(sniff::body(raw)?)
}

/// The description `message` carries in `stream`, its author the dialog
/// end that sent it: a request's From tag, a response's To tag.
fn description(message: &Message<'_>, stream: StatedStream) -> Description {
    let party = match sniff::resp_status(message.raw) {
        Some(_) => sniff::to_tag(message.raw),
        None => sniff::from_tag(message.raw),
    };
    Description {
        party,
        sent_ms: message.at.sent_ms,
        delivered_ms: message.at.delivered_ms,
        rtp: stream.rtp,
        rtcp: stream.rtcp,
        direction: match stream.direction {
            SdpDirection::SendRecv => Direction::SendRecv,
            SdpDirection::SendOnly => Direction::SendOnly,
            SdpDirection::RecvOnly => Direction::RecvOnly,
            SdpDirection::Inactive => Direction::Inactive,
        },
        payload_types: stream.payload_types.iter().filter_map(|pt| PayloadType::new(*pt)).collect(),
    }
}

/// `formats` with the `rtpmap`s of `stream` bound: a telephone event's, and
/// a dynamic payload type's clock rate.
fn bound(formats: Formats, stream: &StatedStream) -> Formats {
    stream.rtpmaps.iter().fold(formats, |formats, (pt, name, rate)| {
        let Some(pt) = PayloadType::new(*pt) else { return formats };
        let carried = if name.eq_ignore_ascii_case("telephone-event") {
            Carried::TelephoneEvent
        } else if name.eq_ignore_ascii_case("CN") {
            Carried::ComfortNoise
        } else {
            Carried::Media
        };
        formats.bind(pt, Format { clock_rate: *rate, carried })
    })
}
