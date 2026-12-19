use sip_message::datagram::MAX_UDP_PAYLOAD;

use super::*;

/// What a message of `was` bytes, sent toward an IP literal or not, holds
/// its edits to.
fn held(was: usize, literal: bool) -> Held<'static> {
    let bounds = Bounds { lines: 132, line: 8192 };
    let datagram = literal.then_some(MAX_UDP_PAYLOAD.max(was));
    Held { reason_taken: true, bounds, lines: 132, carried: Vec::new(), datagram }
}

/// Seventy lines of a kilobyte each, within the lines and the line length
/// a head holds, their bytes past the largest UDP payload.
fn swelling() -> Vec<Edit> {
    let lines = (0..70).map(|n| format!("{n}{}", "x".repeat(1000))).collect();
    vec![Edit::set("X-Swell", lines)]
}

/// An edit set whose own bytes pass what the copy may hold toward an IP
/// literal, the largest UDP payload or the message as built where it is
/// larger, is refused before a copy is built; toward a host name, or where
/// the message as built is larger still, it is not.
#[test]
fn an_edit_set_past_the_datagram_is_refused_before_a_copy_is_built() {
    let edits = swelling();
    assert_eq!(within_a_head(edits.iter(), &held(500, true)), Err(Discarded));
    assert_eq!(within_a_head(edits.iter(), &held(MAX_UDP_PAYLOAD + 1, true)), Err(Discarded));
    assert_eq!(within_a_head(edits.iter(), &held(500, false)), Ok(()));
    assert_eq!(within_a_head(edits.iter(), &held(200_000, true)), Ok(()));
}
