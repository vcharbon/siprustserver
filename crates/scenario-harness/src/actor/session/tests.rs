use super::{Codecs, DialogKey, SessionChange, Sessions, Video};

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
    s.change(SessionChange::Hold(super::Stance::SendOnly));
    let held = s.offer(d(), OWN);
    assert_eq!(version(&held), "2");
    assert!(held.ends_with("a=sendonly\r\n"), "{held}");
    let answered = s.answer(d(), OWN, &offer("0 8"));
    assert_eq!(version(&answered), "2");
    s.change(SessionChange::Hold(super::Stance::Active));
    assert_eq!(s.offer(d(), OWN), OWN.replace("o=bob 7 1", "o=bob 7 3"));
}

fn av_offer(video_port: u32) -> Vec<u8> {
    let mut o = String::from_utf8(offer("0")).unwrap();
    o.push_str(&format!("m=video {video_port} RTP/AVP 31\r\na=rtpmap:31 H261/90000\r\n"));
    o.into_bytes()
}

fn m_lines(sdp: &str) -> Vec<&str> {
    sdp.lines().filter(|l| l.starts_with("m=")).collect()
}

#[test]
fn a_party_that_accepts_video_answers_it_and_keeps_it_in_its_next_offer() {
    let mut s = Sessions::new(super::Video { offers: false, accepts: true }, super::Codecs::Own);
    let d = || DialogKey::of("t1", "t2");
    let answer = s.answer(d(), OWN, &av_offer(10010));
    assert_eq!(m_lines(&answer), ["m=audio 20000 RTP/AVP 0", "m=video 20010 RTP/AVP 31"]);
    let next = s.offer(d(), OWN);
    assert_eq!(m_lines(&next), ["m=audio 20000 RTP/AVP 0 8", "m=video 20010 RTP/AVP 31 34"]);
}

#[test]
fn a_party_that_refuses_video_keeps_its_slot_disabled_in_its_next_offer() {
    let mut s = Sessions::default();
    let d = || DialogKey::of("t1", "t2");
    let answer = s.answer(d(), OWN, &av_offer(10010));
    assert_eq!(m_lines(&answer), ["m=audio 20000 RTP/AVP 0", "m=video 0 RTP/AVP 31"]);
    let next = s.offer(d(), OWN);
    assert_eq!(m_lines(&next), ["m=audio 20000 RTP/AVP 0 8", "m=video 0 RTP/AVP 31"]);
}

#[test]
fn a_party_adds_its_video_then_takes_it_down_in_the_same_slot() {
    let mut s = Sessions::default();
    let d = || DialogKey::of("t1", "t2");
    s.answer(d(), OWN, &offer("0"));
    s.change(SessionChange::Stream { add: true });
    let added = s.offer(d(), OWN);
    assert_eq!(m_lines(&added), ["m=audio 20000 RTP/AVP 0 8", "m=video 20010 RTP/AVP 31 34"]);
    assert_eq!(version(&added), "2");
    assert_eq!(s.offer(d(), OWN), added, "a re-sent offer is the same bytes, the same version");
    s.change(SessionChange::Stream { add: false });
    let removed = s.offer(d(), OWN);
    assert_eq!(m_lines(&removed), ["m=audio 20000 RTP/AVP 0 8", "m=video 0 RTP/AVP 31 34"]);
    assert_eq!(version(&removed), "3");
    let refused = s.answer(d(), OWN, &av_offer(10010));
    assert_eq!(m_lines(&refused)[1], "m=video 0 RTP/AVP 31", "{refused}");
}

#[test]
fn a_video_offering_party_s_invite_carries_both_streams_on_distinct_ports() {
    let mut s = Sessions::new(super::Video { offers: true, accepts: true }, super::Codecs::Own);
    let invite = s.invite(OWN);
    assert_eq!(m_lines(&invite), ["m=audio 20000 RTP/AVP 0 8", "m=video 20010 RTP/AVP 31 34"]);
    let two_audio =
        format!("{}m=audio 10002 RTP/AVP 0\r\n", String::from_utf8(offer("0")).unwrap());
    let answer = s.answer(DialogKey::of("a", "b"), OWN, two_audio.as_bytes());
    assert_eq!(m_lines(&answer), ["m=audio 20000 RTP/AVP 0", "m=audio 20002 RTP/AVP 0"]);
}

#[test]
fn a_party_that_only_accepts_video_offers_none_of_its_own() {
    let mut s = Sessions::new(super::Video { offers: false, accepts: true }, super::Codecs::Own);
    assert_eq!(m_lines(&s.invite(OWN)), ["m=audio 20000 RTP/AVP 0 8"]);
    let first = s.offer(DialogKey::of("t1", "t2"), OWN);
    assert_eq!(m_lines(&first), ["m=audio 20000 RTP/AVP 0 8"]);
}

#[test]
fn an_answer_a_later_offer_changed_is_superseded() {
    let mut s = Sessions::new(super::Video { offers: true, accepts: true }, super::Codecs::Own);
    let d = || DialogKey::of("t1", "t2");
    let invite_offer = offer("0");
    s.answer(d(), OWN, &invite_offer);
    assert!(!s.superseded(&d(), &invite_offer), "its latest description is that answer");
    s.offer(d(), OWN);
    assert!(s.superseded(&d(), &invite_offer), "an UPDATE changed the session since");
    assert!(!s.superseded(&d(), &offer("8")), "an offer never answered is no repeat");
    assert!(!s.superseded(&DialogKey::of("t1", "t3"), &invite_offer), "another dialog");
}

#[test]
fn a_party_narrows_its_codecs_then_restores_them_each_a_new_version() {
    let mut s = Sessions::new(super::Video::default(), super::Codecs::Wide { te: 101 });
    let d = || DialogKey::of("t1", "t2");
    let first = s.offer(d(), OWN);
    assert_eq!(m_lines(&first), ["m=audio 20000 RTP/AVP 0 8 101"]);
    s.change(SessionChange::Codecs(super::CodecChange::Narrow));
    let narrowed = s.offer(d(), OWN);
    assert_eq!((m_lines(&narrowed), version(&narrowed)), (vec!["m=audio 20000 RTP/AVP 0"], "2"));
    assert_eq!(m_lines(&s.answer(d(), OWN, &offer("0 8"))), ["m=audio 20000 RTP/AVP 0"]);
    s.change(SessionChange::Codecs(super::CodecChange::Restore));
    let restored = s.offer(d(), OWN);
    assert_eq!(m_lines(&restored), ["m=audio 20000 RTP/AVP 0 8 101"]);
    assert!(restored.contains("a=rtpmap:101 telephone-event/8000\r\n"), "{restored}");
}

fn origin(sdp: &str) -> &str {
    sdp.lines().find_map(|l| l.strip_prefix("o=")).expect("o=")
}

fn breaking(b: super::OriginBreak) -> Sessions {
    Sessions::default().breaking(Some(b))
}

#[test]
fn a_version_back_break_is_made_once_on_the_party_s_second_description_then_continued() {
    let mut s = breaking(super::OriginBreak::VersionBack);
    let d = || DialogKey::of("t1", "t2");
    assert_eq!(version(&s.reoffer(d(), OWN)), "1", "a dialog's first description breaks nothing");
    assert_eq!(version(&s.reoffer(d(), OWN)), "0");
    assert_eq!(version(&s.answer(d(), OWN, &offer("8"))), "1");
    assert_eq!(version(&s.reoffer(d(), OWN)), "2");
}

#[test]
fn a_same_version_break_waits_for_a_changed_description() {
    let mut s = breaking(super::OriginBreak::SameVersion);
    let d = || DialogKey::of("t1", "t2");
    s.answer(d(), OWN, &offer("0 8"));
    assert_eq!(version(&s.reoffer(d(), OWN)), "1", "a repeat keeps its version lawfully");
    assert_eq!(version(&s.answer(d(), OWN, &offer("8"))), "1");
    assert_eq!(version(&s.answer(d(), OWN, &offer("0"))), "2");
}

#[test]
fn a_moved_username_or_address_is_kept_on_every_later_description_of_the_dialog() {
    let d = || DialogKey::of("t1", "t2");
    let mut s = breaking(super::OriginBreak::Username);
    s.reoffer(d(), OWN);
    assert_eq!(origin(&s.reoffer(d(), OWN)), "bob-moved 7 1 IN IP4 192.0.2.2");
    assert_eq!(origin(&s.answer(d(), OWN, &offer("8"))), "bob-moved 7 2 IN IP4 192.0.2.2");
    assert_eq!(origin(&s.reoffer(DialogKey::of("t1", "t3"), OWN)), "bob 7 1 IN IP4 192.0.2.2");
    let mut s = breaking(super::OriginBreak::Address);
    s.reoffer(d(), OWN);
    assert_eq!(origin(&s.answer(d(), OWN, &offer("8"))), "bob 7 2 IN IP4 198.51.100.1");
}

#[test]
fn neither_a_repeated_answer_nor_an_offer_in_a_response_carries_a_break() {
    let mut s = breaking(super::OriginBreak::VersionBack);
    let d = || DialogKey::of("t1", "t2");
    s.answer(d(), OWN, &offer("0 8"));
    assert_eq!(version(&s.answer(d(), OWN, &offer("0 8"))), "1", "a repeat");
    assert_eq!(version(&s.offer(d(), OWN)), "1", "an offer in a response");
    assert_eq!(version(&s.reoffer(d(), OWN)), "0", "the party's own request");
}

#[test]
fn a_party_at_an_address_states_it_in_every_description_whatever_else_it_states() {
    let at = "198.51.100.7:40000".parse().unwrap();
    let mut s = Sessions::new(Video { offers: true, accepts: true }, Codecs::Narrow).at(Some(at));
    let d = || DialogKey::of("t1", "t2");
    let offered = s.invite(OWN);
    assert_eq!(
        offered,
        "v=0\r\no=bob 7 1 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio \
         40000 RTP/AVP 0\r\nm=video 40010 RTP/AVP 31 34\r\na=rtpmap:31 H261/90000\r\n\
         a=rtpmap:34 H263/90000\r\n"
    );
    assert_eq!(s.reoffer(d(), OWN), offered, "nothing changed, the version neither");
    let answered = s.answer(d(), OWN, &offer("0 8"));
    assert_eq!(version(&answered), "2");
    assert!(answered.contains("c=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 40000 "), "{answered}");
}

#[test]
fn a_party_at_an_ipv6_address_states_its_family() {
    let mut s = Sessions::default().at(Some("[2001:db8::7]:40000".parse().unwrap()));
    let offered = s.invite(OWN);
    assert!(offered.contains("o=bob 7 1 IN IP6 2001:db8::7\r\n"), "{offered}");
    assert!(offered.contains("c=IN IP6 2001:db8::7\r\n"), "{offered}");
}

/// The move resumes a held session, under one identity.
#[test]
fn a_party_that_moves_states_its_new_address_and_is_on_hold_no_more() {
    let at = |port| Some(std::net::SocketAddr::from(([198, 51, 100, 7], port)));
    let mut s = Sessions::default().at(at(40_000));
    let d = || DialogKey::of("t1", "t2");
    s.reoffer(d(), OWN);
    s.change(SessionChange::Hold(super::Stance::Inactive));
    assert!(s.reoffer(d(), OWN).contains("a=inactive"));
    s.change(SessionChange::Move(at(40_004).unwrap()));
    let moved = s.reoffer(d(), OWN);
    assert!(moved.contains("m=audio 40004 ") && !moved.contains("a=inactive"), "{moved}");
    assert_eq!(origin(&moved), "bob 7 3 IN IP4 198.51.100.7");
}
