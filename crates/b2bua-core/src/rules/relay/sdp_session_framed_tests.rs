//! A description framed in a multipart body (RFC 2046 §5.1.1): restated inside
//! its part, or left as written where it was located in another body.

use super::*;

/// `sdp` as the second part of a `multipart/mixed;boundary=b` body, its part
/// stating its `Content-Length`.
fn framed(sdp: &str) -> String {
    format!(
        "--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n{sdp}\r\n--b--\r\n",
        sdp.len()
    )
}

/// What reaches leg `to` of the framed `body`, its description located as
/// the message's own reading locates it.
fn send_framed(call: &mut Call, to: &str, carried: Carried, body: &str) -> String {
    let at = description_at(&mixed(), None, body.as_bytes());
    let bytes = body.as_bytes().to_vec();
    let from = Author::Leg("b-2");
    let crossing = Crossing {
        dialog: None,
        author: from,
        authored_on: None,
        wrote: None,
        carried,
        answers: Answers::Nothing,
    };
    let out = continue_crossing(call, to, crossing, bytes, at, &AsWritten);
    String::from_utf8(out).unwrap()
}

fn mixed() -> MediaType {
    MediaType::parse(&SipStr::from_static("multipart/mixed;boundary=b")).unwrap()
}

/// RFC 2046 §5.1.1: a description restated inside its part keeps the body
/// framed, the part's `Content-Length` restated with it.
#[test]
fn a_framed_description_restated_restates_its_parts_length() {
    let mut c = call();
    send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::Opening,
        &sdp("bob 202 1 IN IP4 192.0.2.2", 20000),
    );
    let carol = sdp("carol 303 1 IN IP4 192.0.2.3", 30000);
    let out = send_framed(&mut c, "a", Carried::InDialog, &framed(&carol));
    let restated = sdp("bob 202 2 IN IP4 192.0.2.2", 30000);
    assert_eq!(out, framed(&restated));
}

/// A description located in another body than the one leaving is no part's
/// content there: the body leaves as it came, the leg's session state and
/// facts as they stood.
#[test]
fn a_description_located_in_another_body_leaves_it_as_written() {
    let mut c = call();
    send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::Opening,
        &sdp("bob 202 1 IN IP4 192.0.2.2", 20000),
    );
    let held = (c.a_leg.sdp_session.clone(), c.a_leg.sdp_facts.clone());
    let carol = framed(&sdp("carol 303 1 IN IP4 192.0.2.3", 30000));
    let at = description_at(&mixed(), None, carol.as_bytes());
    let unread = format!("{carol}--b\r\n");
    let bytes = unread.as_bytes().to_vec();
    let crossing = Crossing {
        dialog: None,
        author: Author::Leg("b-2"),
        authored_on: None,
        wrote: None,
        carried: Carried::InDialog,
        answers: Answers::Nothing,
    };
    let out = continue_crossing(&mut c, "a", crossing, bytes, at, &AsWritten);
    assert_eq!(String::from_utf8(out).unwrap(), unread);
    assert_eq!((c.a_leg.sdp_session.clone(), c.a_leg.sdp_facts.clone()), held);
}
