//! The stream order a description goes back to the author of a laid one in
//! (RFC 3264 §8.1), and the m-lines it keeps there.

use super::*;
use sip_message::DescriptionAt;

/// A video-only description: `origin`, its one stream on `port`.
fn video(origin: &str, port: u16) -> String {
    format!(
        "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=video {port} RTP/AVP 96\r\n"
    )
}

/// With three parties sharing one sess-id, the far party's next description
/// goes back in the order of the author restated toward the leg it came from
/// — named by that leg, not guessed from the sess-id — with the m-line that
/// author never described after its own (RFC 3264 §8.1).
#[test]
fn the_far_description_goes_back_through_the_leg_it_came_from() {
    let mut c = call();
    let av = "v=0\r\no=- 0 0 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\nm=video 20002 RTP/AVP 96\r\n";
    send(&mut c, "a", Author::Leg("b-1"), Carried::Opening, av);
    send(&mut c, "b-3", Author::Leg("a"), Carried::Opening, &sdp("- 0 0 IN IP4 192.0.2.1", 10000));
    let spliced = send(
        &mut c,
        "a",
        Author::Leg("b-2"),
        Carried::InDialog,
        &video("- 0 0 IN IP4 192.0.2.3", 30000),
    );
    assert!(spliced.ends_with("m=audio 0 RTP/AVP 0\r\nm=video 30000 RTP/AVP 96\r\n"), "{spliced}");
    let next = "v=0\r\no=- 0 0 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=video 10002 RTP/AVP 96\r\n";
    let to_author = send(&mut c, "b-2", Author::Leg("a"), Carried::InDialog, next);
    assert!(
        to_author.ends_with("m=video 10002 RTP/AVP 96\r\nm=audio 0 RTP/AVP 0\r\n"),
        "{to_author}"
    );
}

/// The slot map of a restatement only reorders what goes back to the author
/// it was made from: during a hold on a media server, the caller's own
/// re-offer relayed to another leg leaves in the caller's order.
#[test]
fn the_slot_map_only_serves_the_restated_author() {
    let mut c = call();
    let av = "v=0\r\no=bob 202 1 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\nm=video 20002 RTP/AVP 96\r\n";
    send(&mut c, "a", Author::Leg("b-1"), Carried::Opening, av);
    send(
        &mut c,
        "a",
        Author::Leg("b-2"),
        Carried::InDialog,
        &video("media 404 1 IN IP4 192.0.2.4", 40000),
    );
    let alice = "v=0\r\no=alice 101 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\nm=video 10004 RTP/AVP 96\r\n";
    send(&mut c, "b-1", Author::Leg("a"), Carried::Opening, alice);
    assert_eq!(
        send(&mut c, "b-1", Author::Leg("a"), Carried::InDialog, alice),
        alice,
        "to Bob: as written"
    );
    assert!(
        send(&mut c, "b-2", Author::Leg("a"), Carried::InDialog, alice)
            .ends_with("m=video 10004 RTP/AVP 96\r\nm=audio 10002 RTP/AVP 0\r\n"),
        "to the media server: its own stream first"
    );
}

/// The caller's next description, its audio rejected, as it goes to the media
/// server of [`on_media_server`].
const ALICE: &str = "v=0\r\no=alice 101 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=video 10004 RTP/AVP 96\r\n";

/// The caller `a` holding bob's audio and video from `b-1`, then the media
/// server `b-2`'s video alone, which that server described in the slot after
/// the audio it never described.
fn on_media_server() -> Call {
    let mut c = call();
    let av = "v=0\r\no=bob 202 1 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\nm=video 20002 RTP/AVP 96\r\n";
    send(&mut c, "a", Author::Leg("b-1"), Carried::Opening, av);
    send(
        &mut c,
        "a",
        Author::Leg("b-2"),
        Carried::InDialog,
        &video("media 404 1 IN IP4 192.0.2.4", 40000),
    );
    c
}

/// The caller's description going back to the media server: an offer keeps
/// the rejected audio after the video (RFC 3264 §8.1); an answer to an offer
/// the stack holds no reading of leaves without it, the stack's own padding.
#[test]
fn only_an_answer_to_an_unread_offer_leaves_without_the_padding() {
    let mut c = on_media_server();
    let to_media = |c: &mut Call, answers: Answers<'_>| {
        let body = ALICE.as_bytes().to_vec();
        let at = Some(DescriptionAt::whole(body.len()));
        let author = Author::Leg("a");
        let crossing = Crossing {
            dialog: None,
            author,
            authored_on: None,
            wrote: None,
            carried: Carried::InDialog,
            answers,
        };
        let out = continue_crossing(c, "b-2", crossing, body, at, policy(SdpForm::AsWritten));
        String::from_utf8(out).unwrap()
    };
    let offer = to_media(&mut c.clone(), Answers::Nothing);
    assert!(offer.ends_with("m=video 10004 RTP/AVP 96\r\nm=audio 0 RTP/AVP 0\r\n"), "{offer}");
    let answer = to_media(&mut c, Answers::Unread);
    assert!(answer.ends_with("t=0 0\r\nm=video 10004 RTP/AVP 96\r\n"), "{answer}");
}

/// The caller's description in an ACK whose 2xx left no offer owed in it
/// answers an offer the stack holds no reading of: it goes back to the media
/// server without the padding.
#[test]
fn an_ack_owing_no_read_offer_leaves_without_the_padding() {
    let mut c = on_media_server();
    let leaving = Leaving::description(ALICE.as_bytes().to_vec());
    let rides = Rides::Ack { owed: None };
    let out = continue_on_leg(&mut c, "b-2", None, Author::Leg("a"), rides, leaving, &AsWritten);
    let out = String::from_utf8(out.body).unwrap();
    assert!(out.ends_with("t=0 0\r\nm=video 10004 RTP/AVP 96\r\n"), "{out}");
}
