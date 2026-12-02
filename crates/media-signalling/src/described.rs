//! A message's session description as the rules read it: its first audio
//! stream, the [`Description`] its author states by it, and the formats its
//! `rtpmap`s bind.

use rtp_rules::{Carried, Description, Direction, Format, Formats};
use rtp_wire::PayloadType;
use sip_message::early_media::early_media_in;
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
/// end that sent it: a request's From tag, a response's To tag. A stream
/// stating `a=rtcp-mux` (RFC 5761) takes its RTCP on its RTP address. A
/// provisional's `P-Early-Media` (RFC 5009) narrows its author's direction:
/// what the network lets flow before the answer.
pub fn description(message: &Message<'_>, stream: StatedStream) -> Description {
    let status = sniff::resp_status(message.raw);
    let party = match status {
        Some(_) => sniff::to_tag(message.raw),
        None => sniff::from_tag(message.raw),
    };
    let own = direction_of(stream.direction);
    let direction = match status {
        Some(101..=199) => early_media_in(message.raw).map_or(own, |by| narrowed(own, by)),
        _ => own,
    };
    Description {
        party,
        sent_ms: message.at.sent_ms,
        delivered_ms: message.at.delivered_ms,
        rtp: stream.rtp,
        rtcp: if stream.rtcp_mux { stream.rtp } else { stream.rtcp },
        direction,
        payload_types: stream.payload_types.iter().filter_map(|pt| PayloadType::new(*pt)).collect(),
    }
}

fn direction_of(stated: SdpDirection) -> Direction {
    match stated {
        SdpDirection::SendRecv => Direction::SendRecv,
        SdpDirection::SendOnly => Direction::SendOnly,
        SdpDirection::RecvOnly => Direction::RecvOnly,
        SdpDirection::Inactive => Direction::Inactive,
    }
}

/// `own` sending and receiving only where `by`, from the same author's
/// view, lets media flow too.
fn narrowed(own: Direction, by: SdpDirection) -> Direction {
    let by = direction_of(by);
    match (own.sends() && by.sends(), own.receives() && by.receives()) {
        (true, true) => Direction::SendRecv,
        (true, false) => Direction::SendOnly,
        (false, true) => Direction::RecvOnly,
        (false, false) => Direction::Inactive,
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
