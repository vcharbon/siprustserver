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

/// Once broken, the dialog stays restated: the author's next description,
/// one above its own last, continues the version the far party holds — on a
/// node that took the call over from its replica too.
#[test]
fn the_authors_next_description_after_a_break_stays_restated_across_a_replica() {
    let mut c = held();
    from_bob(&mut c, "bob 202 3 IN IP4 192.0.2.2", 20002);
    let codec = MsgpackCodec::new();
    let mut replica = codec.decode(&codec.encode(&c).unwrap()).unwrap();
    let out = from_bob(&mut replica, "bob 202 4 IN IP4 192.0.2.2", 20004);
    assert_eq!(out, sdp("bob 202 7 IN IP4 192.0.2.2", 20004));
}
