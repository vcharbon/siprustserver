use super::{DialogKey, Sessions};

const OWN: &str = "v=0\r\no=bob 7 1 IN IP4 192.0.2.2\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0 8\r\n";

fn offer(formats: &str) -> Vec<u8> {
    format!("v=0\r\no=a 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP {formats}\r\n").into_bytes()
}

fn version(sdp: &str) -> &str {
    sdp.lines().find_map(|l| l.strip_prefix("o=")).and_then(|o| o.split(' ').nth(2)).expect("o=")
}

#[test]
fn a_repeated_answer_keeps_its_version_and_a_changed_one_raises_it_by_one() {
    let mut s = Sessions::default();
    let d = || DialogKey::of("t1", "t2");
    assert_eq!(version(&s.answer(d(), OWN, &offer("0 8"))), "1");
    assert_eq!(version(&s.answer(d(), OWN, &offer("0 8"))), "1");
    assert_eq!(version(&s.answer(d(), OWN, &offer("8"))), "2");
    assert_eq!(version(&s.offer(d(), OWN)), "3");
}

#[test]
fn each_dialog_is_its_own_session() {
    let mut s = Sessions::default();
    s.answer(DialogKey::of("a", "f1"), OWN, &offer("8"));
    let other = s.answer(DialogKey::of("f2", "a"), OWN, &offer("0 8"));
    assert_eq!(version(&other), "1");
}

#[test]
fn a_dialog_s_first_description_continues_the_invite_s_offer() {
    let mut s = Sessions::default();
    s.invite(OWN);
    let answer = s.answer(DialogKey::of("a", "f1"), OWN, &offer("8"));
    assert_eq!(version(&answer), "2");
    assert!(answer.starts_with("v=0\r\no=bob 7 2 IN IP4 192.0.2.2\r\n"), "{answer}");
}

#[test]
fn an_own_description_stating_a_later_version_raises_it_by_one() {
    let mut s = Sessions::default();
    s.invite(OWN);
    let later = OWN.replace("o=bob 7 1", "o=bob 7 2");
    assert_eq!(version(&s.answer(DialogKey::of("a", "f1"), &later, &offer("0 8"))), "2");
}

#[test]
fn a_hold_then_a_resume_each_raise_the_version_and_a_held_party_answers_send_only() {
    let mut s = Sessions::default();
    let d = || DialogKey::of("t1", "t2");
    s.offer(d(), OWN);
    s.hold(super::Stance::SendOnly);
    let held = s.offer(d(), OWN);
    assert_eq!(version(&held), "2");
    assert!(held.ends_with("a=sendonly\r\n"), "{held}");
    let answered = s.answer(d(), OWN, &offer("0 8"));
    assert_eq!(version(&answered), "2");
    s.hold(super::Stance::Active);
    assert_eq!(s.offer(d(), OWN), OWN.replace("o=bob 7 1", "o=bob 7 3"));
}
