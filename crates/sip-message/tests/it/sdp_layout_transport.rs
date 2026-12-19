//! A stream laid among m-lines of its media type that differ in transport
//! (RFC 3264 §6: an answered stream keeps its offered transport): it takes
//! the m-line of its own transport where one is free, else one of its media
//! type. Each placement holds to it: an answer laid on its offer
//! (`answer_layout`), a description shorter than what the peer holds
//! (`held_layout`), a new author restated by media type (`Placement::ByKind`).

use sip_message::sdp_layout::{answer_layout, held_layout};
use sip_message::sdp_session::{restate, OriginLine, Placement, StatedSession};

/// Best-effort SRTP offered as two m-lines: the secure profile first, the
/// plain one after.
fn best_effort_srtp() -> Vec<String> {
    vec!["audio 10000 RTP/SAVP 0".to_string(), "audio 10002 RTP/AVP 0".to_string()]
}

fn sdp(m: &str) -> Vec<u8> {
    format!("v=0\r\no=b 1 1 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\n{m}")
        .into_bytes()
}

fn plain_audio() -> Vec<u8> {
    sdp("m=audio 20000 RTP/AVP 0\r\n")
}

/// An answer made to another offer than the peer's, one plain audio stream,
/// takes the peer's plain audio m-line; the secure one leaves rejected.
#[test]
fn an_answer_to_another_offer_takes_the_m_line_of_its_transport() {
    let laid = answer_layout(&plain_audio(), &best_effort_srtp(), None);
    assert_eq!(laid.slots, vec![None, Some(0)]);
}

/// A description of one plain audio stream, where the peer holds a secure
/// and a plain audio m-line, goes in the plain one; the secure one stays,
/// rejected.
#[test]
fn a_shorter_description_keeps_its_stream_in_the_held_m_line_of_its_transport() {
    let laid = held_layout(&plain_audio(), &best_effort_srtp()).expect("fewer streams than held");
    assert_eq!(laid.slots, vec![None, Some(0)]);
}

/// A new author's plain audio stream, restated where the dialog's session
/// holds a live secure and a live plain audio m-line, takes the plain one;
/// the secure one keeps its position, rejected under its own transport.
#[test]
fn a_new_authors_stream_takes_the_live_slot_of_its_transport() {
    let stated = StatedSession {
        origin: "b2b 700 7 IN IP4 192.0.2.10".to_string(),
        media: best_effort_srtp(),
    };
    let out = restate(&plain_audio(), OriginLine::Next(&stated), Placement::ByKind)
        .expect("a restatement");
    assert_eq!(out.slots, vec![None, Some(0)]);
    assert_eq!(
        String::from_utf8(out.sdp).unwrap(),
        "v=0\r\no=b2b 700 8 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio 0 RTP/SAVP 0\r\nm=audio 20000 RTP/AVP 0\r\n"
    );
}

/// With no m-line of its transport, a stream still takes the first free one
/// of its media type, in each placement.
#[test]
fn a_stream_with_no_m_line_of_its_transport_takes_one_of_its_media_type() {
    let secure_only =
        vec!["audio 10000 RTP/SAVP 0".to_string(), "video 10002 RTP/AVP 96".to_string()];
    assert_eq!(answer_layout(&plain_audio(), &secure_only, None).slots, vec![Some(0), None]);
    assert_eq!(held_layout(&plain_audio(), &secure_only).unwrap().slots, vec![Some(0), None]);
    let stated =
        StatedSession { origin: "b2b 700 7 IN IP4 192.0.2.10".to_string(), media: secure_only };
    let out = restate(&plain_audio(), OriginLine::Next(&stated), Placement::ByKind).unwrap();
    assert_eq!(out.slots, vec![Some(0), None]);
}
