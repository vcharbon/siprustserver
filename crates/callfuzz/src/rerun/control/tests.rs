use super::*;

/// A plain call is as long as what is left and half a second more, its ringing
/// told apart only where it is long.
#[test]
fn a_plain_call_is_drawn_out_to_the_length_of_what_is_left() {
    let by = |ring_ms, talk_ms, answered| {
        as_long(&Wire { ring_ms, talk_ms, answered, ..Wire::default() }).to_string()
    };
    assert_eq!(by(1100, 2000, true), "ring-ms=1100,talk-ms=2500");
    assert_eq!(by(20, 2003, true), "talk-ms=2600");
    assert_eq!(by(1, 0, false), "ring-ms=600");
}

/// What a plain call lacks is added on the side of the answer that has it, and
/// an INFO more than that, and than the requests what is left sent.
#[test]
fn a_plain_call_is_given_the_messages_it_lacks() {
    let wire = |before, after, requests| Wire { before, after, requests, ..Wire::default() };
    let by = |left: Wire| as_many(&left, &wire(6, 8, 0)).map(|by| by.to_string());
    assert_eq!(by(wire(9, 0, 0)).as_deref(), Some("rings=2,infos=2"));
    assert_eq!(by(wire(6, 17, 0)).as_deref(), Some("infos=4"));
    assert_eq!(by(wire(6, 12, 2)).as_deref(), Some("infos=3"));
    assert_eq!(by(wire(6, 8, 1)), None);
}

/// A plain call held shows its length once it lasts longer than the plainest.
#[test]
fn a_length_is_shown_by_a_call_that_outlasts_the_plainest() {
    let shows = |by: &str, ring_ms, talk_ms, answered| {
        let call = Wire { ring_ms, talk_ms, answered, ..Wire::default() };
        no_length(by.parse().unwrap(), &call).is_none()
    };
    assert!(shows("talk-ms=2600", 10, 2003, true));
    assert!(!shows("talk-ms=2600", 10, 300, true), "it failed at once");
    assert!(!shows("talk-ms=1000", 10, 1003, true), "it is the plainest call");
    assert!(!shows("talk-ms=2600", 5000, 0, false), "it never was held");
    assert!(shows("ring-ms=3600", 3000, 0, false));
}

/// A plain call shows a count of messages where it took as many of those added
/// as what is left sent, one at least, and failed at a later one.
#[test]
fn a_count_is_shown_by_a_call_that_took_some_of_the_messages_added() {
    let why = |by: &str, call: Wire, left: Wire| no_count(by.parse().unwrap(), &call, &left);
    let infos = |infos, taken| Wire { answered: true, heard: 9, infos, taken, ..Wire::default() };
    let sent = |requests| Wire { requests, ..Wire::default() };
    assert_eq!(why("infos=4", infos(3, 2), sent(2)), None);
    let first = "a plain call fails so at the first INFO added to it";
    assert_eq!(why("infos=4", infos(1, 0), sent(0)).as_deref(), Some(first));
    let few = why("infos=4", infos(2, 1), sent(2)).unwrap();
    assert!(few.starts_with("it took only 1 INFO added to it"), "{few}");
    let all = why("infos=4", infos(4, 4), sent(1)).unwrap();
    assert!(all.starts_with("it took every message added to it"), "{all}");
    assert!(why("infos=4", infos(0, 0), sent(0)).is_some(), "it failed before any");
    let rang = |heard| Wire { heard, ..Wire::default() };
    let left = |rings| Wire { rings, ..Wire::default() };
    assert_eq!(why("rings=4,infos=2", rang(3), left(2)), None);
    let first = "a plain call fails so at the first 180 added to it";
    assert_eq!(why("rings=4,infos=2", rang(1), left(1)).as_deref(), Some(first));
    assert!(why("rings=4,infos=2", rang(3), left(4)).is_some(), "what is left rang as often");
    assert!(why("rings=4,infos=2", rang(5), left(1)).is_some(), "it took every 180");
}
