//! What a run's SIP negotiated for its media, as the media rules read it:
//! one session per Call-ID, its offers with their outcomes
//! ([`Rounds`](super::media_rounds::Rounds)), a description per session
//! description its messages carry (the first audio stream of each), and
//! how the session ended.

use std::collections::BTreeMap;

use rtp_rules::{Description, Direction, Ending, Format, Formats, Instants, Signalling};
use rtp_wire::PayloadType;
use sip_message::sdp_doc::SdpDirection;
use sip_message::sdp_stream::{first_audio_stream, StatedStream};
use sip_message::sniff;
use sip_net_testkit::RecordedSipEntry;

use super::media_rounds::Rounds;

/// The sessions `entries` negotiate, and the formats their `rtpmap`s bind;
/// `None` when no message carries a session description, so a run with no
/// signalling of its media runs no rule against it.
pub(super) fn negotiated(entries: &[RecordedSipEntry]) -> Option<(Signalling, Formats)> {
    let mut sessions: BTreeMap<String, Rounds> = BTreeMap::new();
    let mut formats = Formats::rfc3551();
    let mut answered: BTreeMap<String, bool> = BTreeMap::new();
    let mut described = false;
    for entry in entries {
        let Some(call_id) = sniff::call_id(&entry.raw) else { continue };
        let rounds = sessions.entry(call_id.clone()).or_default();
        let stream = stated(&entry.raw);
        if let Some(stream) = &stream {
            formats = bound(formats, stream);
            described = true;
        }
        rounds.feed(entry, stream.map(|s| description(entry, s)));
        let session = &mut rounds.session;
        let ok = answered.entry(call_id).or_default();
        if session.ended.is_none() && ends(&entry.raw, ok) {
            let at = Instants { sent_ms: entry.sent_ms, delivered_ms: entry.received_ms };
            session.ended = Some(Ending { by: entry.from.to_string(), at });
        }
    }
    let sessions =
        sessions.into_values().map(|r| r.session).filter(|s| !s.exchanges.is_empty()).collect();
    described.then_some((Signalling { sessions }, formats))
}

/// The first audio stream of `raw`'s session description, when it carries
/// one.
fn stated(raw: &[u8]) -> Option<StatedStream> {
    if !sniff::content_type_is(raw, "application/sdp") {
        return None;
    }
    first_audio_stream(sniff::body(raw)?)
}

/// Whether `raw` ends its session: a BYE, or a final failure of an INVITE
/// before any 2xx to one; `answered` is whether a 2xx to an INVITE was seen
/// so far.
fn ends(raw: &[u8], answered: &mut bool) -> bool {
    if sniff::req_method(raw).as_deref() == Some("BYE") {
        return true;
    }
    let invite = sniff::cseq_method_token(raw).as_deref() == Some("INVITE");
    match sniff::resp_status(raw) {
        Some(status) if invite && (200..300).contains(&status) => {
            *answered = true;
            false
        }
        Some(status) if invite && status >= 300 => !*answered,
        _ => false,
    }
}

/// The description `entry` carries in `stream`.
fn description(entry: &RecordedSipEntry, stream: StatedStream) -> Description {
    Description {
        party: entry.from.to_string(),
        sent_ms: entry.sent_ms,
        delivered_ms: entry.received_ms,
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
        let telephone_event = name.eq_ignore_ascii_case("telephone-event");
        formats.bind(pt, Format { clock_rate: *rate, telephone_event })
    })
}
