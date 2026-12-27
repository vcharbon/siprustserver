//! The dialog author's own description that breaks what the far party holds
//! (RFC 3264 §8): restated under the session the far party holds, and every
//! later one of that author restated with it.

use call::{CallBodyCodec, MsgpackCodec};

use super::*;

/// `a`'s dialog carries `b-1`'s session at version 5, its stream on 20000.
fn held() -> Call {
    let mut c = call();
    let opened = send(
        &mut c,
        "a",
        Author::Leg("b-1"),
        Carried::Opening,
        &sdp("bob 202 5 IN IP4 192.0.2.2", 20000),
    );
    assert_eq!(o_line(&opened), "o=bob 202 5 IN IP4 192.0.2.2");
    c
}

/// What reaches `a` of `b-1`'s in-dialog description under `origin`, its
/// stream on `port`.
fn from_bob(c: &mut Call, origin: &str, port: u16) -> String {
    send(c, "a", Author::Leg("b-1"), Carried::InDialog, &sdp(origin, port))
}

#[test]
fn a_version_below_the_held_one_is_restated_above_it() {
    let mut c = held();
    let out = from_bob(&mut c, "bob 202 3 IN IP4 192.0.2.2", 20002);
    assert_eq!(out, sdp("bob 202 6 IN IP4 192.0.2.2", 20002));
}

#[test]
fn the_held_version_over_another_description_is_restated_one_up() {
    let mut c = held();
    let out = from_bob(&mut c, "bob 202 5 IN IP4 192.0.2.2", 20002);
    assert_eq!(out, sdp("bob 202 6 IN IP4 192.0.2.2", 20002));
}

/// The moved origin's own version, three past the held one, is not what the
/// far party receives: it receives the held one's next.
#[test]
fn another_address_or_username_under_the_sess_id_keeps_the_held_origin() {
    for moved in ["bob 202 9 IN IP4 192.0.2.9", "bob-2 202 9 IN IP4 192.0.2.2"] {
        let mut c = held();
        let out = from_bob(&mut c, moved, 20002);
        assert_eq!(out, sdp("bob 202 6 IN IP4 192.0.2.2", 20002), "{moved}");
    }
}

/// A version below the held one over the description the far party holds
/// is a repeat: restated at the held version.
#[test]
fn a_lower_version_repeating_what_is_held_keeps_the_held_version() {
    let mut c = held();
    let out = from_bob(&mut c, "bob 202 4 IN IP4 192.0.2.2", 20000);
    assert_eq!(out, sdp("bob 202 5 IN IP4 192.0.2.2", 20000));
}

/// Once broken, the dialog stays restated: the author's next description
/// continues the version the far party holds, one above its own last, and so
/// does one past that version, which an unbroken dialog would leave as
/// written.
#[test]
fn the_authors_next_descriptions_after_a_break_stay_restated() {
    let mut c = held();
    from_bob(&mut c, "bob 202 3 IN IP4 192.0.2.2", 20002);
    let next = from_bob(&mut c, "bob 202 4 IN IP4 192.0.2.2", 20004);
    assert_eq!(next, sdp("bob 202 7 IN IP4 192.0.2.2", 20004));
    let past = from_bob(&mut c, "bob 202 9 IN IP4 192.0.2.2", 20006);
    assert_eq!(past, sdp("bob 202 8 IN IP4 192.0.2.2", 20006));
}

/// What reaches `a` of `b-1`'s answer under `origin`, its stream on `port`,
/// to a new re-INVITE offer of `a`'s peer.
fn bob_answers(c: &mut Call, origin: &str, port: u16) -> String {
    peer_offers(c, "a", Method::Invite);
    let answering = Carried::answering(&Method::Invite, 200);
    send(c, "a", Author::Leg("b-1"), answering, &sdp(origin, port))
}

/// Once a break is mended in place, each answer of its author to a new offer
/// of the far party is restated: at the version the far party holds when it
/// describes what that party holds (RFC 3264 §8), whatever exchange it
/// answers, and at the next version when it changes it.
#[test]
fn the_authors_unchanged_answers_after_a_mended_break_keep_the_held_version() {
    let mut c = held();
    let mended = bob_answers(&mut c, "bob 202 5 IN IP4 192.0.2.2", 20002);
    assert_eq!(mended, sdp("bob 202 6 IN IP4 192.0.2.2", 20002));
    for exchange in 0..2 {
        let unchanged = bob_answers(&mut c, "bob 202 5 IN IP4 192.0.2.2", 20002);
        assert_eq!(unchanged, mended, "unchanged answer {exchange}: the held version");
    }
    let changed = bob_answers(&mut c, "bob 202 5 IN IP4 192.0.2.2", 20004);
    assert_eq!(changed, sdp("bob 202 7 IN IP4 192.0.2.2", 20004));
}

/// An author stepping its own version over what the far party holds, once
/// its break is mended in place, describes nothing new: its answer is
/// restated at the held version, not at the next.
#[test]
fn the_authors_raised_version_over_an_unchanged_answer_keeps_the_held_version() {
    let mut c = held();
    let mended = bob_answers(&mut c, "bob 202 5 IN IP4 192.0.2.2", 20002);
    assert_eq!(mended, sdp("bob 202 6 IN IP4 192.0.2.2", 20002));
    let raised = bob_answers(&mut c, "bob 202 9 IN IP4 192.0.2.2", 20002);
    assert_eq!(raised, mended, "the held version");
}

/// Once a break is mended in place, the author's second answer in the same
/// exchange, under the same `o=` value over another description, is a change:
/// restated at the next version, never at the one the far party holds over
/// another description (RFC 3264 §8).
#[test]
fn the_authors_changed_answer_in_the_same_exchange_after_a_mended_break_is_the_next_version() {
    let mut c = held();
    let mended = bob_answers(&mut c, "bob 202 5 IN IP4 192.0.2.2", 20002);
    assert_eq!(mended, sdp("bob 202 6 IN IP4 192.0.2.2", 20002));
    let answering = Carried::answering(&Method::Invite, 200);
    let changed = sdp("bob 202 5 IN IP4 192.0.2.2", 20004);
    let out = send(&mut c, "a", Author::Leg("b-1"), answering, &changed);
    assert_eq!(out, sdp("bob 202 7 IN IP4 192.0.2.2", 20004));
}

/// The same for the author's own re-offer: once its break is mended in place,
/// its re-offer of what the far party holds is restated at the held version.
#[test]
fn the_authors_unchanged_reoffer_after_a_mended_break_keeps_the_held_version() {
    let mut c = held();
    let mended = from_bob(&mut c, "bob 202 5 IN IP4 192.0.2.2", 20002);
    assert_eq!(mended, sdp("bob 202 6 IN IP4 192.0.2.2", 20002));
    let unchanged = from_bob(&mut c, "bob 202 5 IN IP4 192.0.2.2", 20002);
    assert_eq!(unchanged, mended, "the held version");
}

/// The call decoded from its encoded body after a break holds the dialog's
/// session state as it stood, and restates the author's next description
/// past the held version as the undecoded call does.
#[test]
fn the_decoded_call_keeps_the_dialog_restated_after_a_break() {
    let mut c = held();
    from_bob(&mut c, "bob 202 3 IN IP4 192.0.2.2", 20002);
    let codec = MsgpackCodec::new();
    let mut decoded = codec.decode(&codec.encode(&c).unwrap()).unwrap();
    assert_eq!(decoded.a_leg.sdp_session, c.a_leg.sdp_session);
    assert_eq!(decoded.a_leg.sdp_facts, c.a_leg.sdp_facts);
    let out = from_bob(&mut decoded, "bob 202 9 IN IP4 192.0.2.2", 20004);
    assert_eq!(out, sdp("bob 202 7 IN IP4 192.0.2.2", 20004));
}

/// The same inside an early dialog, whose session state is the dialog's own:
/// the caller's description in `f1` of `b-1`, changed under the version her
/// INVITE stated, is restated one up, and the decoded call keeps that
/// dialog's state and restates her next description above it.
#[test]
fn the_decoded_call_keeps_an_early_dialog_restated_after_a_break() {
    let mut c = forked();
    let changed = sdp("alice 1 1 IN IP4 192.0.2.1", 10002);
    let out = in_f1(&mut c, Author::Leg("a"), Carried::InDialog, &changed);
    assert_eq!(out, sdp("alice 1 2 IN IP4 192.0.2.1", 10002));
    let codec = MsgpackCodec::new();
    let mut decoded = codec.decode(&codec.encode(&c).unwrap()).unwrap();
    assert_eq!(decoded.b_legs[0].dialogs, c.b_legs[0].dialogs);
    let restated = |d: &call::Dialog| d.sdp_session.as_ref().is_some_and(|s| s.restated);
    assert!(decoded.b_legs[0].dialogs.iter().any(restated), "f1 holds the restatement");
    let next = sdp("alice 1 9 IN IP4 192.0.2.1", 10004);
    let out = in_f1(&mut decoded, Author::Leg("a"), Carried::InDialog, &next);
    assert_eq!(out, sdp("alice 1 3 IN IP4 192.0.2.1", 10004));
}

/// `b-1`'s peer opened `b-1`'s own dialog toward `a`: `a`'s descriptions
/// reach `b-1` under `a`'s session, as written.
fn alice_opens_on_b1(c: &mut Call) {
    let opening = sdp("alice 101 1 IN IP4 192.0.2.1", 10000);
    let out = send(c, "b-1", Author::Leg("a"), Carried::Opening, &opening);
    assert_eq!(out, opening);
}

/// Under a policy re-serializing a peer's description once the call has a
/// restatement, the far party's re-offer leaves as written while nothing is
/// restated.
#[test]
fn a_compliant_reoffer_leaves_as_written_in_a_call_without_restatement() {
    let mut c = held();
    alice_opens_on_b1(&mut c);
    let reoffer = sdp("alice 101 2 IN IP4 192.0.2.1", 10002);
    let out =
        send_in(&mut c, "b-1", Author::Leg("a"), Carried::InDialog, &reoffer, SdpForm::Canonical);
    assert_eq!(out, reoffer);
}

/// Mending a party's own break is no restatement of the call: under the same
/// policy, the far party's compliant re-offer still leaves as written, and the
/// breaking party's next description leaves as it wrote it but for its `o=`.
#[test]
fn a_mended_break_leaves_every_description_in_its_authors_form() {
    let mut c = held();
    alice_opens_on_b1(&mut c);
    from_bob(&mut c, "bob 202 3 IN IP4 192.0.2.2", 20002);
    let reoffer = sdp("alice 101 2 IN IP4 192.0.2.1", 10002);
    let out =
        send_in(&mut c, "b-1", Author::Leg("a"), Carried::InDialog, &reoffer, SdpForm::Canonical);
    assert_eq!(out, reoffer);
    let bob_next = sdp("bob 202 4 IN IP4 192.0.2.2", 20004);
    let out =
        send_in(&mut c, "a", Author::Leg("b-1"), Carried::InDialog, &bob_next, SdpForm::Canonical);
    assert_eq!(out, sdp("bob 202 7 IN IP4 192.0.2.2", 20004));
}

/// Two audio streams under `origin`, the first on `first`, the second on
/// `second`.
fn two_audio(origin: &str, first: u16, second: u16) -> String {
    format!(
        "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio {first} RTP/AVP 0\r\nm=audio {second} RTP/AVP 8\r\n"
    )
}

/// The author's own description restated keeps each of its streams in its own
/// slot (RFC 3264 §8: the author's stream table is the dialog's), a rejected
/// one first included; so does its next description.
#[test]
fn a_broken_descriptions_streams_keep_their_own_slots() {
    let mut c = call();
    let opened = two_audio("bob 202 5 IN IP4 192.0.2.2", 0, 20000);
    assert_eq!(send(&mut c, "a", Author::Leg("b-1"), Carried::Opening, &opened), opened);
    let lower = two_audio("bob 202 3 IN IP4 192.0.2.2", 0, 20002);
    let out = send(&mut c, "a", Author::Leg("b-1"), Carried::InDialog, &lower);
    assert_eq!(out, two_audio("bob 202 6 IN IP4 192.0.2.2", 0, 20002));
    let next = two_audio("bob 202 4 IN IP4 192.0.2.2", 20004, 0);
    let out = send(&mut c, "a", Author::Leg("b-1"), Carried::InDialog, &next);
    assert_eq!(out, two_audio("bob 202 7 IN IP4 192.0.2.2", 20004, 0));
}

/// The same for the author's description closing a version gap the stack
/// left by answering its offer itself (a glare 491).
#[test]
fn a_skipped_versions_streams_keep_their_own_slots() {
    let mut c = call();
    let opened = two_audio("bob 202 1 IN IP4 192.0.2.2", 0, 20000);
    assert_eq!(send(&mut c, "a", Author::Leg("b-1"), Carried::Opening, &opened), opened);
    let refused = two_audio("bob 202 2 IN IP4 192.0.2.2", 0, 20004);
    super::super::super::stated_versions::note_version(&mut c, "b-1", refused.as_bytes());
    let after = two_audio("bob 202 3 IN IP4 192.0.2.2", 0, 20002);
    let out = send(&mut c, "a", Author::Leg("b-1"), Carried::InDialog, &after);
    assert_eq!(out, two_audio("bob 202 2 IN IP4 192.0.2.2", 0, 20002));
}

/// One audio stream under `origin` on `port`, the session's address as
/// [`two_audio`] states it.
fn one_audio(origin: &str, port: u16) -> String {
    format!(
        "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 192.0.2.2\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\n"
    )
}

/// `a`'s dialog carries `b-1`'s two audio streams at version 5.
fn two_held() -> Call {
    let mut c = call();
    let opened = two_audio("bob 202 5 IN IP4 192.0.2.2", 20000, 20002);
    assert_eq!(send(&mut c, "a", Author::Leg("b-1"), Carried::Opening, &opened), opened);
    c
}

/// What reaches `a` of `b-1`'s answer of `status` to the open re-INVITE of
/// `a`'s peer, describing its first stream alone under the version `a` holds:
/// a break, mended one up with the second slot kept rejected.
fn bob_answers_one(c: &mut Call, status: u16) -> String {
    let answering = Carried::answering(&Method::Invite, status);
    let fewer = one_audio("bob 202 5 IN IP4 192.0.2.2", 20000);
    send(c, "a", Author::Leg("b-1"), answering, &fewer)
}

/// `two_audio` at version 6 with its second slot rejected: what `a` receives
/// of [`bob_answers_one`]'s mended description.
fn one_mended() -> String {
    format!("{}m=audio 0 RTP/AVP 8\r\n", one_audio("bob 202 6 IN IP4 192.0.2.2", 20000))
}

/// An author describing fewer streams than the far party holds, its break
/// mended in a reliable provisional: the final repeating that provisional in
/// the same exchange keeps the version the provisional gave (RFC 3264 §8),
/// the rejected slot it carries included.
#[test]
fn the_final_repeating_a_mending_provisional_with_fewer_streams_keeps_its_version() {
    let mut c = two_held();
    peer_offers(&mut c, "a", Method::Invite);
    let early = bob_answers_one(&mut c, 183);
    assert_eq!(early, one_mended());
    let fin = bob_answers_one(&mut c, 200);
    assert_eq!(fin, early, "the final repeating its provisional");
}

/// Once that break is mended, the author's unchanged provisional and final to
/// a new re-INVITE both repeat what the far party holds: the held version.
#[test]
fn an_unchanged_provisional_and_final_with_fewer_streams_after_a_mend_keep_the_held_version() {
    let mut c = two_held();
    peer_offers(&mut c, "a", Method::Invite);
    let mended = bob_answers_one(&mut c, 200);
    assert_eq!(mended, one_mended());
    peer_offers(&mut c, "a", Method::Invite);
    let early = bob_answers_one(&mut c, 183);
    let fin = bob_answers_one(&mut c, 200);
    assert_eq!(fin, early, "the final repeating its provisional");
    assert_eq!(early, mended, "the held version");
}

/// Once that break is mended, the author's unchanged answer to a new
/// re-INVITE is restated at the held version, its rejected slot as before.
#[test]
fn an_unchanged_answer_with_fewer_streams_after_a_mend_keeps_the_held_version() {
    let mut c = two_held();
    peer_offers(&mut c, "a", Method::Invite);
    let mended = bob_answers_one(&mut c, 200);
    assert_eq!(mended, one_mended());
    peer_offers(&mut c, "a", Method::Invite);
    let again = bob_answers_one(&mut c, 200);
    assert_eq!(again, mended, "the held version");
}

/// Audio streams on `ports` under `origin`, each stating its own address, no
/// session-level one.
fn stream_addressed(origin: &str, ports: &[u16]) -> String {
    let streams: String =
        ports.iter().map(|p| format!("m=audio {p} RTP/AVP 0\r\nc=IN IP4 192.0.2.2\r\n")).collect();
    format!("v=0\r\no={origin}\r\ns=-\r\nt=0 0\r\n{streams}")
}

/// The same with stream-level addresses alone, where the rejected slot the
/// mend keeps carries the author's first stream address (RFC 4566 §5.7): two
/// unchanged answers after the mend keep the held version, a changed one takes
/// the next.
#[test]
fn stream_addressed_answers_with_fewer_streams_after_a_mend_repeat_then_change() {
    let mut c = call();
    let opened = stream_addressed("bob 202 5 IN IP4 192.0.2.2", &[20000, 20002]);
    assert_eq!(send(&mut c, "a", Author::Leg("b-1"), Carried::Opening, &opened), opened);
    let answering = Carried::answering(&Method::Invite, 200);
    let rejected = "m=audio 0 RTP/AVP 0\r\nc=IN IP4 192.0.2.2\r\n";
    let fewer = stream_addressed("bob 202 5 IN IP4 192.0.2.2", &[20000]);
    peer_offers(&mut c, "a", Method::Invite);
    let mended = send(&mut c, "a", Author::Leg("b-1"), answering, &fewer);
    let at_six = stream_addressed("bob 202 6 IN IP4 192.0.2.2", &[20000]);
    assert_eq!(mended, format!("{at_six}{rejected}"));
    for exchange in 0..2 {
        peer_offers(&mut c, "a", Method::Invite);
        let again = send(&mut c, "a", Author::Leg("b-1"), answering, &fewer);
        assert_eq!(again, mended, "unchanged answer {exchange}: the held version");
    }
    peer_offers(&mut c, "a", Method::Invite);
    let moved = stream_addressed("bob 202 5 IN IP4 192.0.2.2", &[20004]);
    let changed = send(&mut c, "a", Author::Leg("b-1"), answering, &moved);
    let at_seven = stream_addressed("bob 202 7 IN IP4 192.0.2.2", &[20004]);
    assert_eq!(changed, format!("{at_seven}{rejected}"));
}
