use super::*;

fn line(name: &str, value: &str) -> SipHeader {
    SipHeader { name: SipStr::owned(name), value: SipStr::owned(value) }
}

/// A 401 and a 407 the relay stripped of their challenge leave as 403.
#[test]
fn a_challenge_status_without_its_challenge_leaves_as_403() {
    let carried = [line("Reason", "SIP;cause=401")];
    assert_eq!(challenge_less_as_forbidden(401, "Unauthorized", &carried), (403, "Forbidden"));
    assert_eq!(
        challenge_less_as_forbidden(407, "Proxy Authentication Required", &[]),
        (403, "Forbidden")
    );
}

/// Each status owes its own challenge: the other one does not discharge it.
#[test]
fn a_challenge_status_carrying_the_other_challenge_leaves_as_403() {
    let www = [line("WWW-Authenticate", "Digest realm=\"b\", nonce=\"n\"")];
    let proxy = [line("Proxy-Authenticate", "Digest realm=\"b\", nonce=\"n\"")];
    assert_eq!(challenge_less_as_forbidden(401, "Unauthorized", &proxy), (403, "Forbidden"));
    assert_eq!(
        challenge_less_as_forbidden(407, "Proxy Authentication Required", &www),
        (403, "Forbidden")
    );
}

/// A final carrying the challenge its status is defined by, in any casing,
/// leaves as it is.
#[test]
fn a_challenge_status_carrying_its_challenge_leaves_as_is() {
    let www = [line("www-authenticate", "Digest realm=\"b\", nonce=\"n\"")];
    let proxy = [line("Proxy-Authenticate", "Digest realm=\"b\", nonce=\"n\"")];
    assert_eq!(challenge_less_as_forbidden(401, "Unauthorized", &www), (401, "Unauthorized"));
    assert_eq!(challenge_less_as_forbidden(407, "Proxy Auth", &proxy), (407, "Proxy Auth"));
}

/// Only the challenge statuses map: a 420 or a 422 without its defining
/// header, and any other final, leave as they are.
#[test]
fn every_other_final_leaves_as_is() {
    for (status, reason) in [(420, "Bad Extension"), (422, "Session Interval Too Small")] {
        assert_eq!(challenge_less_as_forbidden(status, reason, &[]), (status, reason));
    }
    for (status, reason) in [(200, "OK"), (403, "Denied"), (486, "Busy Here")] {
        assert_eq!(challenge_less_as_forbidden(status, reason, &[]), (status, reason));
    }
}
