use super::*;

use crate::media::figures::tests::{document, runs, sent_and_relayed, trace};

/// Alice's 600 ms, of which the relay forwarded the packets `heard`.
fn judged(heard: &[u16], runs: &[LegRun]) -> (MediaReport, Vec<Finding>) {
    judge(&trace(&sent_and_relayed(30, heard)), runs, None, &document())
}

#[test]
fn a_stream_its_call_s_other_leg_never_heard_past_500_ms_is_lost_at_its_start() {
    let (media, failures) = judged(&[], &runs(10_000));
    assert_eq!(
        failures,
        [Finding::MediaLost {
            stream: 0,
            from_leg: "A".into(),
            to_leg: None,
            at_start: true,
            lost_ms: 600,
            fails_past_ms: 500,
        }]
    );
    assert_eq!((media.mode.as_str(), media.audio.as_str()), ("shape", "synthetic"));
}

#[test]
fn a_loss_after_the_start_past_500_ms_fails_and_one_past_200_ms_is_shown_degraded() {
    let (_, failures) = judged(&[0, 29], &runs(10_000));
    assert!(
        matches!(failures.as_slice(), [Finding::MediaLost { at_start: false, lost_ms: 560, .. }]),
        "{failures:?}"
    );
    let heard: Vec<u16> = (0..30).filter(|seq| !(5..17).contains(seq)).collect();
    let (media, failures) = judged(&heard, &runs(10_000));
    assert_eq!(failures, []);
    let s = &media.figures.streams[0];
    assert_eq!((s.lost_ms, s.lost), (240, Band::Degraded));
}

#[test]
fn a_stream_no_leg_of_its_call_has_an_endpoint_to_hear_fails_nothing() {
    let alone = &runs(10_000)[..1];
    let (media, failures) = judged(&[], alone);
    assert_eq!(failures, []);
    let s = &media.figures.streams[0];
    assert_eq!((s.listened, s.cut_ms), (false, 600));
}
