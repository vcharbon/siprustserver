use sip_message::datagram::MAX_UDP_PAYLOAD;

use super::*;

/// What a message of `was` bytes, measuring `allowed`, sent toward
/// `destination`, holds its edits to.
fn held(was: usize, destination: &(String, u16)) -> Held<'_> {
    let allowed = Measure { lines: 132, longest: 8192 };
    Held { reason_taken: true, allowed, was, destination }
}

/// Seventy lines of a kilobyte each, within the lines and the line length
/// a head holds, their bytes past the largest UDP payload.
fn swelling() -> Vec<Edit> {
    let lines = (0..70).map(|n| format!("{n}{}", "x".repeat(1000))).collect();
    vec![Edit::set("X-Swell", lines)]
}

/// An edit set whose own bytes pass the largest UDP payload toward an IP
/// literal, where the message as built fits it, is refused before any copy
/// is built; toward a host name, or where the message as built did not fit,
/// it is not.
#[test]
fn an_edit_set_past_the_datagram_is_refused_before_a_copy_is_built() {
    let literal = ("192.0.2.1".to_string(), 5060);
    let name = ("proxy.example.com".to_string(), 5060);
    let edits = swelling();
    assert_eq!(within_a_head(&edits, held(500, &literal)), Err(Discarded));
    assert_eq!(within_a_head(&edits, held(500, &name)), Ok(()));
    assert_eq!(within_a_head(&edits, held(MAX_UDP_PAYLOAD + 1, &literal)), Ok(()));
}
