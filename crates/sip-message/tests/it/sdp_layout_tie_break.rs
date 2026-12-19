//! Transport only breaks ties among m-lines of a stream's media type (RFC
//! 3264 §6): it never turns a held-order fit into a positional one, and a
//! stream at port 0, which carries no media, never takes the m-line of a
//! transport from a live stream.

use sip_message::sdp_layout::{answer_layout, held_layout};
use sip_message::sdp_session::{restate, OriginLine, Placement, StatedSession};

fn sdp(m: &str) -> Vec<u8> {
    format!("v=0\r\no=b 1 1 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\n{m}")
        .into_bytes()
}

fn media(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

/// A rejected plain audio stream, then a live plain one.
fn rejected_then_live_plain() -> Vec<u8> {
    sdp("m=audio 0 RTP/AVP 0\r\nm=audio 20000 RTP/AVP 0\r\n")
}

/// Held image, secure audio, video, plain audio; a plain audio stream then a
/// video one fit the held order by media type alone (audio in the secure
/// line, video after it) and are so laid, though the plain line is later.
#[test]
fn streams_fitting_the_held_order_by_media_type_alone_are_laid_in_it() {
    let held = media(&[
        "image 1000 udptl t38",
        "audio 1002 RTP/SAVP 0",
        "video 1004 RTP/AVP 96",
        "audio 1006 RTP/AVP 0",
    ]);
    let streams = sdp("m=audio 2000 RTP/AVP 0\r\nm=video 2002 RTP/AVP 96\r\n");
    let laid = held_layout(&streams, &held).expect("fewer streams than held");
    assert_eq!(laid.slots, vec![None, Some(0), Some(1), None]);
}

/// Offered secure then plain audio; a rejected plain stream ahead of a live
/// plain one leaves the plain line to the live stream.
#[test]
fn an_answers_rejected_stream_leaves_the_m_line_of_its_transport_to_a_live_one() {
    let offer = media(&["audio 10000 RTP/SAVP 0", "audio 10002 RTP/AVP 0"]);
    let laid = answer_layout(&rejected_then_live_plain(), &offer, None);
    assert_eq!(laid.slots, vec![Some(0), Some(1)]);
}

/// Offered secure audio at port 0, then live plain audio; the answer's live
/// plain stream takes the one live line, its rejected stream the other.
#[test]
fn an_answers_live_stream_keeps_the_only_live_m_line_from_a_rejected_one() {
    let offer = media(&["audio 0 RTP/SAVP 0", "audio 10002 RTP/AVP 0"]);
    let laid = answer_layout(&rejected_then_live_plain(), &offer, None);
    assert_eq!(laid.slots, vec![Some(0), Some(1)]);
}

/// A new author's rejected plain stream ahead of a live plain one, where the
/// session holds live secure and plain audio: the live stream takes the plain
/// slot.
#[test]
fn a_new_authors_rejected_stream_leaves_the_slot_of_its_transport_to_a_live_one() {
    let stated = StatedSession {
        origin: "b2b 700 7 IN IP4 192.0.2.10".to_string(),
        media: media(&["audio 10000 RTP/SAVP 0", "audio 10002 RTP/AVP 0"]),
    };
    let out = restate(&rejected_then_live_plain(), OriginLine::Next(&stated), Placement::ByKind)
        .expect("a restatement");
    assert_eq!(out.slots, vec![Some(0), Some(1)]);
}
