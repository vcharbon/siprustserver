//! A message's session description as the rules read it: its first audio
//! stream, the [`Description`] its author states by it, and the formats its
//! `rtpmap`s bind.

use rtp_rules::{Carried, Description, Direction, Format, Formats};
use rtp_wire::PayloadType;
use sip_message::sdp_doc::SdpDirection;
use sip_message::sdp_stream::{first_audio_stream, StatedStream};
use sip_message::sniff;

use crate::Message;

/// The encoding name of RFC 4733 telephone events in an `a=rtpmap`.
const TELEPHONE_EVENT: &str = "telephone-event";

/// The encoding name of RFC 3389 comfort noise in an `a=rtpmap`.
const COMFORT_NOISE: &str = "CN";

/// The first audio stream of `raw`'s session description, when it carries
/// one.
pub fn stated(raw: &[u8]) -> Option<StatedStream> {
    if !sniff::content_type_is(raw, "application/sdp") {
        return None;
    }
    first_audio_stream(sniff::body(raw)?)
}

/// The description `message` carries in `stream`, its author the dialog
/// end that sent it: a request's From tag, a response's To tag.
pub fn description(message: &Message<'_>, stream: StatedStream) -> Description {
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

/// `formats` with the `rtpmap`s of `stream` bound: a telephone event's, a
/// comfort noise's, and a dynamic payload type's clock rate.
pub fn bound(formats: Formats, stream: &StatedStream) -> Formats {
    stream.rtpmaps.iter().fold(formats, |formats, (pt, name, rate)| {
        let Some(pt) = PayloadType::new(*pt) else { return formats };
        let carried = if name.eq_ignore_ascii_case(TELEPHONE_EVENT) {
            Carried::TelephoneEvent
        } else if name.eq_ignore_ascii_case(COMFORT_NOISE) {
            Carried::ComfortNoise
        } else {
            Carried::Media
        };
        formats.bind(pt, Format { clock_rate: *rate, carried })
    })
}
