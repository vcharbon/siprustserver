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

/// What a message's description states as the offers and answers read it:
/// the media line of its audio stream, whether that line is refused (port
/// 0, RFC 3264 §6), and the [`Description`] its author states by it.
#[derive(Debug, Clone)]
pub(crate) struct Described {
    pub(crate) media_line: usize,
    pub(crate) refused: bool,
    pub(crate) description: Description,
}

/// The description `message` carries in `stream`, its author the dialog
/// end that sent it: a request's From tag, a response's To tag. A stream
/// stating `a=rtcp-mux` (RFC 5761) takes its RTCP on its RTP address.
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
        rtcp: if stream.rtcp_mux { stream.rtp } else { stream.rtcp },
        direction: direction_of(stream.direction),
        payload_types: stream.payload_types.iter().filter_map(|pt| PayloadType::new(*pt)).collect(),
    }
}

/// The direction `raw`'s `P-Early-Media` states (RFC 5009 §8) for the
/// audio stream the rules read, where it states one: on the media line of
/// `raw`'s own description where it carries one that does not refuse it,
/// else on `offered`, the line of the offer it belongs to, else on the
/// first.
pub(crate) fn early_media(raw: &[u8], offered: Option<usize>) -> Option<SdpDirection> {
    let own = stated(raw).filter(|s| !s.refused).map(|s| s.media_line);
    let line = own.or(offered).unwrap_or(0);
    early_media_in(raw, line)
}

/// `description` sending and receiving only where `by`, from its author's
/// view, lets media flow too: what the network lets flow before the answer.
pub(crate) fn narrowed_by(description: Description, by: SdpDirection) -> Description {
    let direction = narrowed(description.direction, by);
    Description { direction, ..description }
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
