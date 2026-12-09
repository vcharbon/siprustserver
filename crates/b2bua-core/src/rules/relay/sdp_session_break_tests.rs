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

#[test]
fn another_address_or_username_under_the_sess_id_keeps_the_held_origin() {
    for moved in ["bob 202 6 IN IP4 192.0.2.9", "bob-2 202 6 IN IP4 192.0.2.2"] {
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
    let out = from_bob(&mut decoded, "bob 202 9 IN IP4 192.0.2.2", 20004);
    assert_eq!(out, sdp("bob 202 7 IN IP4 192.0.2.2", 20004));
}
