use super::*;

use media_harness::player::{HeardEvent, Tape};
use scenario_harness::ListenerQuality;

use crate::media::figures::tests::{
    document, heard_code, hearing, runs_with_an_event, with_an_event,
};
use crate::media::figures::{figures, peers};
use crate::media::sockets::SocketRun;

/// The events lost of Alice's one, stated as digit 5, Bob hearing `heard`.
fn lost_hearing(heard: &[u8]) -> Vec<Failure> {
    let mut runs = runs_with_an_event();
    let mut document = document();
    runs[0].plan.plays[0].stream.telephone_events[0].digit = Some(5);
    let stated = runs[0].plan.plays[0].stream.telephone_events.clone();
    document.media.as_mut().unwrap().streams[0].telephone_events = stated;
    hearing(&mut runs, 1, heard.iter().map(|code| heard_code(0xA, *code, true)).collect());
    let peers = peers(&document);
    let figures = figures(&with_an_event(&[]), &runs, &peers, ListenerQuality::DEFAULT);
    misheard(&figures, &runs, &peers, &document)
}

#[test]
fn a_stated_digit_not_heard_or_heard_as_another_is_lost() {
    let lost = |heard| Failure::MediaEventLost {
        stream: 0,
        from_leg: "A".into(),
        event: 0,
        digit: 5,
        heard,
    };
    assert_eq!(lost_hearing(&[5]), []);
    assert_eq!(lost_hearing(&[]), [lost(None)]);
    assert_eq!(lost_hearing(&[1]), [lost(Some(1))]);
}

/// What `aligned` finds wrong and beyond.
type Found = (Vec<(usize, Option<u8>)>, Vec<u8>);

#[test]
fn digits_are_aligned_so_that_one_lost_or_added_leaves_the_others_heard() {
    let cases: [(&[u8], &[u8], Found); 6] = [
        (&[1, 5], &[1, 5], (vec![], vec![])),
        (&[1, 5], &[5], (vec![(0, None)], vec![])),
        (&[1, 5, 9], &[1, 9], (vec![(1, None)], vec![])),
        (&[1, 5, 9], &[1, 7, 9], (vec![(1, Some(7))], vec![])),
        (&[1, 5], &[1, 1, 5], (vec![], vec![1])),
        (&[], &[3], (vec![], vec![3])),
    ];
    for (pressed, heard, found) in cases {
        assert_eq!(aligned(pressed, heard), found, "{pressed:?} heard as {heard:?}");
    }
}

/// A digit whose packets reach two sockets, its listener moving meanwhile,
/// is one digit; the same code started again is another.
#[test]
fn a_digit_split_between_two_sockets_is_heard_once() {
    let mut runs = runs_with_an_event();
    let five = heard_code(0xA, 5, false);
    let rest = HeardEvent { ended: true, duration: 1600, ..five };
    let again = HeardEvent { start: rtp_wire::Timestamp::new(8000), ..rest };
    let moved = SocketRun {
        name: "moved".into(),
        stranger: false,
        local: "127.0.0.3:40010".parse().unwrap(),
        tape: Tape::default(),
        heard_events: vec![rest, again],
        rebound: Vec::new(),
    };
    hearing(&mut runs, 1, vec![five]);
    runs[1].further = vec![moved];
    assert_eq!(runs[1].events_heard(None), [rest, again]);
    assert_eq!(runs[1].events_heard(Some("own")), [five]);
}
