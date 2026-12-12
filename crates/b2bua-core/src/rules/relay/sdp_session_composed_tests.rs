//! A description the stack composes for a request of its own belongs to the
//! session its dialog carries (RFC 3264 §8): it opens that session or states
//! its next version, and the dialog records it.

use super::*;
use crate::rules::relay::composed_on_dialog;

const COMPOSED: &str = "b2bua 7 7 IN IP4 192.0.2.9";

/// [`forked`] whose INVITE carried no description: `b-1` holds no session.
fn offerless() -> Call {
    let mut c = forked();
    c.b_legs[0].sdp_session = call::DialogSdpSession::default();
    c
}

/// What leaves on `b-1`'s dialog `tag` of the description the stack composed
/// under [`COMPOSED`], every stream rejected.
fn composed(c: &mut Call, tag: &str) -> String {
    let id = call::DialogId { our_tag: "as".into(), peer_tag: tag.into() };
    let body = sdp(COMPOSED, 0).into_bytes();
    let offerless = crate::rules::relay::Rides::Request { method: &Method::Invite, answers: None };
    let out = composed_on_dialog(c, "b-1", &id, body, offerless, &AsWritten);
    String::from_utf8(out).unwrap()
}

/// `b-1` confirmed on its dialog `f1`, holding the session `f1` carried.
fn confirm_f1(c: &mut Call) {
    adopt_confirmed_dialog(&mut c.b_legs[0], "f1");
    call::testkit::stage_leg(&mut c.b_legs[0], LegState::Confirmed);
}

/// On a dialog that carries no session the composed description opens it as
/// composed, and the caller's first description there is its next version;
/// a fork it never crossed still takes the caller's as written.
#[test]
fn a_composed_description_opens_the_session_of_its_dialog() {
    let mut c = offerless();
    assert_eq!(composed(&mut c, "f1"), sdp(COMPOSED, 0));
    let offer = sdp("alice 1 1 IN IP4 192.0.2.1", 10000);

    let mut other = c.clone();
    adopt_confirmed_dialog(&mut other.b_legs[0], "f2");
    call::testkit::stage_leg(&mut other.b_legs[0], LegState::Confirmed);
    assert_eq!(send(&mut other, "b-1", Author::Leg("a"), Carried::InDialog, &offer), offer);

    confirm_f1(&mut c);
    let restated = send(&mut c, "b-1", Author::Leg("a"), Carried::InDialog, &offer);
    assert_eq!(o_line(&restated), "o=b2bua 7 8 IN IP4 192.0.2.9");
}

/// On an early dialog that carries a session the composed description states
/// its next version, and the session's author is restated above it.
#[test]
fn a_composed_description_continues_the_session_of_an_early_dialog() {
    let mut c = forked();
    assert_eq!(o_line(&composed(&mut c, "f1")), "o=alice 1 2 IN IP4 192.0.2.1");
    let reoffer = sdp("alice 1 2 IN IP4 192.0.2.1", 10002);
    let relayed = in_f1(&mut c, Author::Leg("a"), Carried::InDialog, &reoffer);
    assert_eq!(o_line(&relayed), "o=alice 1 3 IN IP4 192.0.2.1");
}

/// On the confirmed dialog the composed description states the next version
/// once, and the session's author is restated above it.
#[test]
fn a_composed_description_continues_the_session_of_the_confirmed_dialog() {
    let mut c = forked();
    confirm_f1(&mut c);
    assert_eq!(o_line(&composed(&mut c, "f1")), "o=alice 1 2 IN IP4 192.0.2.1");
    let reoffer = sdp("alice 1 2 IN IP4 192.0.2.1", 10002);
    let relayed = send(&mut c, "b-1", Author::Leg("a"), Carried::InDialog, &reoffer);
    assert_eq!(o_line(&relayed), "o=alice 1 3 IN IP4 192.0.2.1");
}

/// On a fork beside the confirmed dialog the composed description leaves as
/// composed and the leg's session, the confirmed dialog's, does not move: the
/// caller's own next description still leaves as written.
#[test]
fn a_composed_description_on_a_losing_fork_leaves_the_confirmed_session_alone() {
    let mut c = forked();
    confirm_f1(&mut c);
    assert_eq!(composed(&mut c, "f2"), sdp(COMPOSED, 0));
    let reoffer = sdp("alice 1 2 IN IP4 192.0.2.1", 10002);
    assert_eq!(send(&mut c, "b-1", Author::Leg("a"), Carried::InDialog, &reoffer), reoffer);
}
