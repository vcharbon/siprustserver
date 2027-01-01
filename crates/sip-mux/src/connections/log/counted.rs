//! What the log says of a run past the events it keeps.

use super::*;

/// Every connection the system opened is known by where it came from, and the last line says
/// how many events are missing, and how many connections were refused or turned away in all.
#[test]
fn what_is_left_out_is_counted_and_who_connected_is_known() {
    let party = SocketAddr::from(([192, 0, 2, 1], 6000));
    let from = |nth: usize| {
        let port = u16::try_from(10_000 + nth).expect("a port");
        SocketAddr::from(([192, 0, 2, 9], port))
    };
    let log = ConnectionLog::new(Clock::test_at(1_000));
    assert_eq!(log.lines(0, 0), "");
    log.note(Whose { party, to: from(0), is_own: false }, Happened::Refused);
    for nth in 1..=KEPT {
        log.note(Whose { party, to: from(nth), is_own: false }, Happened::Opened);
    }
    log.note(Whose { party, to: from(0), is_own: false }, Happened::Refused);

    assert_eq!(log.left_out(), 2);
    assert_eq!(log.opened_by_others().len(), KEPT);
    assert!(log.opened_by_others().contains(&(party, from(KEPT))));
    let lines = log.lines(3, 0);
    assert_eq!(lines.lines().count(), KEPT + 1);
    let last: serde_json::Value = serde_json::from_str(lines.lines().last().unwrap()).unwrap();
    assert_eq!(last, serde_json::json!({ "leftOut": 2, "refused": 2, "turnedAway": 3 }));
}

/// A handshake that failed is counted by its reason, one for a limit of this side apart
/// with those it turned away, one too slow apart from both, and so are the failures to take
/// a connection.
#[test]
fn a_connection_not_secured_or_not_taken_is_counted() {
    let log = ConnectionLog::new(Clock::test_at(1_000));
    let whose = Whose {
        party: SocketAddr::from(([192, 0, 2, 1], 6000)),
        to: SocketAddr::from(([192, 0, 2, 9], 10_000)),
        is_own: false,
    };
    for why in
        [Insecure::Untrusted, Insecure::Slow, Insecure::Untrusted, Insecure::Dates, Insecure::Fault]
    {
        log.not_secured(whose, why);
    }
    let lines = log.lines(1, 5);
    let last: serde_json::Value = serde_json::from_str(lines.lines().last().unwrap()).unwrap();
    let unsecured = serde_json::json!({ "untrusted": 2, Insecure::Dates.label(): 1 });
    assert_eq!(last["unsecured"], unsecured);
    assert_eq!(last["slow"], 1);
    assert_eq!((last["turnedAway"].as_u64(), last["acceptFailures"].as_u64()), (Some(1), Some(5)));
}
