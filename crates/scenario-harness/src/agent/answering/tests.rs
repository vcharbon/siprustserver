use super::{answer_to, assert_answers_every_live_stream};

const OWN: &str = "v=0\r\no=bob 7 1 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0 8\r\n";

fn offer(formats: &str, extra: &str) -> Vec<u8> {
    format!("v=0\r\no=a 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP {formats}\r\n{extra}").into_bytes()
}

#[test]
fn an_offer_listing_every_own_format_is_answered_with_the_own_description() {
    assert_eq!(answer_to(OWN, &offer("0 8", ""), None), OWN);
    assert_eq!(answer_to(OWN, &offer("8 0 101", ""), Some(OWN)), OWN);
}

#[test]
fn an_offer_of_one_shared_codec_is_answered_with_it_one_version_up() {
    let answer = answer_to(OWN, &offer("8 18 101", ""), Some(OWN));
    assert_eq!(
        answer,
        "v=0\r\no=bob 7 2 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n"
    );
}

#[test]
fn the_same_offer_answered_twice_is_answered_with_the_same_bytes() {
    let first = answer_to(OWN, &offer("8", ""), Some(OWN));
    assert_eq!(answer_to(OWN, &offer("8", ""), Some(&first)), first);
}

#[test]
fn a_later_answer_back_to_the_own_description_raises_the_version_again() {
    let first = answer_to(OWN, &offer("8", ""), Some(OWN));
    let back = answer_to(OWN, &offer("0 8", ""), Some(&first));
    assert!(back.contains("o=bob 7 3 "), "{back}");
    assert!(back.contains("m=audio 20000 RTP/AVP 0 8\r\n"), "{back}");
}

#[test]
fn a_hold_offer_is_answered_receiving_only() {
    let answer = answer_to(OWN, &offer("0 8", "a=sendonly\r\n"), Some(OWN));
    assert!(answer.ends_with("m=audio 20000 RTP/AVP 0 8\r\na=recvonly\r\n"), "{answer}");
    assert!(answer.contains("o=bob 7 2 "), "{answer}");
}

#[test]
fn an_offer_with_no_shared_codec_is_answered_rejecting_the_stream() {
    let answer = answer_to(OWN, &offer("18", ""), None);
    assert!(answer.ends_with("m=audio 0 RTP/AVP 18\r\n"), "{answer}");
}

#[test]
#[should_panic(expected = "has nothing in common")]
fn a_scripted_answer_rejecting_a_live_stream_panics() {
    let offered = offer("18", "");
    assert_answers_every_live_stream(OWN, &offered, &answer_to(OWN, &offered, None));
}

#[test]
#[should_panic(expected = "does not carry")]
fn a_scripted_answer_to_no_offer_panics() {
    assert_answers_every_live_stream(OWN, b"", OWN);
}
