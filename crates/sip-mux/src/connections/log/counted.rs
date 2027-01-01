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
    assert_eq!(log.lines(0), "");
    log.note(Whose { party, to: from(0), is_own: false }, Happened::Refused);
    for nth in 1..=KEPT {
        log.note(Whose { party, to: from(nth), is_own: false }, Happened::Opened);
    }
    log.note(Whose { party, to: from(0), is_own: false }, Happened::Refused);

    assert_eq!(log.left_out(), 2);
    assert_eq!(log.opened_by_others().len(), KEPT);
    assert!(log.opened_by_others().contains(&(party, from(KEPT))));
    let lines = log.lines(3);
    assert_eq!(lines.lines().count(), KEPT + 1);
    let last: serde_json::Value = serde_json::from_str(lines.lines().last().unwrap()).unwrap();
    assert_eq!(last, serde_json::json!({ "leftOut": 2, "refused": 2, "turnedAway": 3 }));
}
