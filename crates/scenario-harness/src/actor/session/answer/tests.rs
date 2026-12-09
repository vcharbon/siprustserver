use super::answer;

const BOB: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n";

fn offer(media: &str) -> Vec<u8> {
    format!("v=0\r\no=alice 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n{media}")
        .into_bytes()
}

fn answered(media: &str) -> String {
    answer(BOB, &offer(media)).expect("an answer")
}

#[test]
fn an_offer_listing_every_own_format_is_answered_with_the_own_description() {
    let out = answered("m=audio 10000 RTP/AVP 0 8 101\r\na=rtpmap:101 telephone-event/8000\r\n");
    assert_eq!(out, BOB);
}

#[test]
fn a_format_the_offer_lacks_is_dropped_with_its_attributes() {
    let out = answered("m=audio 10000 RTP/AVP 8\r\n");
    assert!(out.ends_with("m=audio 20000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"), "{out}");
}

#[test]
fn a_dynamic_format_takes_the_offer_s_payload_number() {
    let out = answered("m=audio 10000 RTP/AVP 8 96\r\na=rtpmap:96 telephone-event/8000\r\n");
    assert!(out.contains("m=audio 20000 RTP/AVP 8 96\r\n"), "{out}");
    assert!(out.contains("a=rtpmap:96 telephone-event/8000\r\na=fmtp:96 0-15\r\n"), "{out}");
}

#[test]
fn a_stream_with_no_common_format_is_rejected_at_port_0() {
    let out = answered("m=audio 10000 RTP/AVP 0\r\n");
    assert!(out.ends_with("m=audio 0 RTP/AVP 0\r\n"), "{out}");
}

#[test]
fn every_offered_stream_has_its_line_in_order() {
    let out = answered("m=video 10002 RTP/AVP 31\r\nm=audio 10000 RTP/AVP 8\r\nm=audio 0 RTP/AVP 8\r\nm=audio 10004 RTP/AVP 8\r\n");
    let lines: Vec<&str> = out.lines().filter(|l| l.starts_with("m=")).collect();
    assert_eq!(
        lines,
        [
            "m=video 0 RTP/AVP 31",
            "m=audio 20000 RTP/AVP 8",
            "m=audio 0 RTP/AVP 8",
            "m=audio 20004 RTP/AVP 8"
        ]
    );
}

#[test]
fn a_held_stream_is_answered_in_the_direction_it_allows() {
    let sendonly = answered("m=audio 10000 RTP/AVP 8\r\na=sendonly\r\n");
    assert!(sendonly.ends_with("a=recvonly\r\n"), "{sendonly}");
    let inactive = answered("m=audio 10000 RTP/AVP 8\r\na=inactive\r\n");
    assert!(inactive.ends_with("a=inactive\r\n"), "{inactive}");
}

#[test]
fn a_stated_direction_is_restated_in_place() {
    let own = "v=0\r\no=m 1 1 IN IP4 192.0.2.3\r\ns=-\r\nc=IN IP4 192.0.2.3\r\nt=0 0\r\nm=audio 41000 RTP/AVP 8\r\na=sendrecv\r\na=ptime:20\r\n";
    let out = answer(own, &offer("m=audio 10000 RTP/AVP 8\r\na=sendonly\r\n")).expect("an answer");
    assert!(out.ends_with("a=recvonly\r\na=ptime:20\r\n"), "{out}");
    let same = answer(own, &offer("m=audio 10000 RTP/AVP 8\r\n")).expect("an answer");
    assert_eq!(same, own);
}

#[test]
fn a_held_description_restates_each_stream_s_direction() {
    use sip_message::sdp_doc::SdpDirection::{Inactive, SendOnly};
    let held = super::restated(BOB, |_| SendOnly);
    assert!(held.ends_with("a=fmtp:101 0-15\r\na=sendonly\r\n"), "{held}");
    let mrf = "v=0\r\no=m 1 1 IN IP4 192.0.2.3\r\ns=-\r\nc=IN IP4 192.0.2.3\r\nt=0 0\r\nm=audio 41000 RTP/AVP 8\r\na=sendrecv\r\na=ptime:20\r\n";
    assert!(super::restated(mrf, |_| Inactive).ends_with("a=inactive\r\na=ptime:20\r\n"));
    assert_eq!(super::restated(mrf, |d| d), mrf);
}
