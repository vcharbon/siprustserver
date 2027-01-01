//! Which of a party's messages had no connection to go on.

use super::*;

/// What an endpoint gives back had none, unless the party has one of its own open there:
/// that one the system does not read.
#[test]
fn a_message_given_back_had_no_connection_unless_one_was_open() {
    let at = |host: u8, port| SocketAddr::from(([192, 0, 2, host], port));
    let (party, system) = (at(1, 6000), at(9, 5060));
    let log = ConnectionLog::new(Clock::test_at(0));
    let own = Whose { party, to: system, is_own: true };
    log.note(own, Happened::Opened);
    log.never_left((party, system), b"unread");
    log.note(own, Happened::Closed);
    log.never_left((party, system), b"lost");
    for (of, message, had_none) in [
        (party, &b"unread"[..], false),
        (party, b"lost", true),
        (party, b"left", false),
        (at(2, 6000), b"lost", false),
    ] {
        assert_eq!(log.had_none(of, message), had_none, "{of}: {message:?}");
    }
}
