use super::*;

use crate::media::figures::tests::{
    document, heard_code, hearing, runs, runs_with_an_event, sent_and_relayed, trace, with_an_event,
};
use crate::media::fold::tests::{answer, bye, fold, invite, sdp, told, Event};
use crate::media::fold::{LegFold, Start};
use crate::media::script;

/// Alice's 600 ms, of which the relay forwarded the packets `heard`.
fn judged(heard: &[u16], runs: &[LegRun]) -> (MediaReport, Vec<Finding>) {
    shaped(&trace(&sent_and_relayed(30, heard)), runs)
}

/// The media of `runs` off `trace`, played in shape mode.
fn shaped(trace: &MediaTrace, runs: &[LegRun]) -> (MediaReport, Vec<Finding>) {
    judge(MediaReplay::Shape, MediaJudging::default(), trace, runs, None, &document())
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
    assert_eq!((media.mode, media.audio), (MediaReplay::Shape, Voice::Synthetic));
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
fn the_report_states_the_thresholds_its_bands_are_cut_at_and_a_report_stating_none_reads() {
    let (media, _) = judged(&[], &runs(10_000));
    assert_eq!(media.thresholds, Some(Thresholds { normal_up_to_ms: 200, failing_past_ms: 500 }));
    let text = serde_json::to_value(&media).unwrap();
    assert_eq!(
        text["thresholds"],
        serde_json::json!({"normal_up_to_ms": 200, "failing_past_ms": 500})
    );
    let mut older = text;
    older.as_object_mut().unwrap().remove("thresholds");
    for stream in older["figures"]["streams"].as_array_mut().unwrap() {
        for field in ["first_sent_ms", "first_heard_ms", "last_heard_ms", "last_sent_ms"] {
            stream.as_object_mut().unwrap().remove(field);
        }
    }
    let read: MediaReport = serde_json::from_value(older).unwrap();
    assert_eq!(read.thresholds, None);
    assert_eq!(read.figures.streams[0].first_sent_ms, None);
}

#[test]
fn a_stream_no_leg_of_its_call_has_an_endpoint_to_hear_fails_nothing() {
    let alone = &runs(10_000)[..1];
    let (media, failures) = judged(&[], alone);
    assert_eq!(failures, []);
    let s = &media.figures.streams[0];
    assert_eq!((s.listened, s.cut_ms), (false, 600));
}

/// Alice's run off `fold` at the run's end `now_ms`, her endpoint at
/// 127.0.0.2:40000, beside Bob's, who listens until 10 s.
fn folded(mut fold: LegFold, now_ms: u64) -> Vec<LegRun> {
    let ended_ms = fold.finish(now_ms);
    let alice = LegRun {
        plan: fold.plan().clone(),
        voice: Voice::Synthetic,
        local: "127.0.0.2:40000".parse().unwrap(),
        stated: fold.stated().to_vec(),
        starts: fold.starts().to_vec(),
        first_ms: fold.first_ms(),
        ended_ms,
        tape: Default::default(),
        heard_events: Vec::new(),
        further: Vec::new(),
        begun: Default::default(),
        shut: Vec::new(),
        declines: Vec::new(),
        declined: Vec::new(),
        rebound: Vec::new(),
        srtp: None,
    };
    let bob = runs(10_000).remove(1);
    vec![alice, bob]
}

/// Alice's offer, answered by the system with `answered`, her stream due
/// 10 ms after the answer.
fn answered_with(answered: Vec<u8>) -> LegFold {
    let mut fold = fold(10);
    told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp("192.0.2.10:40000", "0", ""))),
            Event::In(100, answered),
            Event::Step(100, "s5"),
        ],
    );
    fold
}

/// The failures of alice's stream judged off a trace of nothing sent.
fn lost_at_start(runs: &[LegRun]) -> Vec<(bool, u64)> {
    let (_, failures) = shaped(&trace(&[]), runs);
    failures
        .iter()
        .filter_map(|f| match f {
            Finding::MediaLost { stream: 0, at_start, lost_ms, .. } => Some((*at_start, *lost_ms)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_stream_whose_address_never_came_is_cut_of_all_it_owed_from_its_due_instant() {
    let unusable = [
        answer(200, "1 INVITE", ""),
        answer(200, "1 INVITE", &sdp("192.0.2.1:0", "0", "")),
        answer(200, "1 INVITE", &sdp("0.0.0.0:30000", "0", "")),
    ];
    for answered in unusable {
        let mut fold = answered_with(answered);
        told(&mut fold, vec![Event::In(3000, bye())]);
        assert_eq!(
            lost_at_start(&folded(fold, 3500)),
            [(true, 620)],
            "its 600 ms and a packet time"
        );
    }
}

#[test]
fn a_stream_still_waiting_at_the_run_s_end_is_cut_of_what_it_owed_until_then() {
    let ended_at = |run_end_ms| {
        let runs = folded(answered_with(answer(200, "1 INVITE", "")), run_end_ms);
        let (media, _) = shaped(&trace(&[]), &runs);
        let [s] = media.figures.streams.as_slice() else { panic!("one stream: {media:?}") };
        (s.played, s.start_ms(), s.cut)
    };
    assert_eq!(ended_at(410), (false, 300, Band::Degraded), "due at 110 ms, the run ended at 410");
    assert_eq!(ended_at(900), (false, 620, Band::Failing), "all its 620 ms owed");
}

#[test]
fn a_stream_due_after_its_leg_s_bye_is_not_judged() {
    let mut fold = fold(5000);
    told(
        &mut fold,
        vec![
            Event::In(100, answer(200, "1 INVITE", &sdp("192.0.2.1:30000", "0", ""))),
            Event::Step(100, "s5"),
            Event::In(3000, bye()),
        ],
    );
    let runs = folded(fold, 9000);
    assert_eq!(lost_at_start(&runs), []);
    let (media, _) = shaped(&trace(&[]), &runs);
    assert_eq!(
        (media.figures.streams.len(), media.figures.legs[0].ended_before.clone()),
        (0, vec![0])
    );
}

#[test]
fn the_wait_for_an_address_adds_to_the_cut_and_the_sum_is_banded() {
    let mut runs = runs(10_000);
    let waited = |runs: &mut Vec<LegRun>, ms| {
        runs[0].starts = vec![Start::Played {
            index: 0,
            due_ms: 0,
            waited_ms: ms,
            replaced: None,
            ssrc: Some(0xA),
            withheld: 0,
        }];
    };
    waited(&mut runs, 3000);
    let heard: Vec<u16> = (0..30).collect();
    let (media, failures) = shaped(&trace(&sent_and_relayed(30, &heard)), &runs);
    let s = &media.figures.streams[0];
    assert_eq!((s.waited_ms, s.cut_ms, s.cut), (3000, 0, Band::Failing));
    assert!(matches!(
        failures.as_slice(),
        [Finding::MediaLost { at_start: true, lost_ms: 3000, .. }]
    ));
    waited(&mut runs, 150);
    let (media, failures) = shaped(&trace(&sent_and_relayed(30, &heard[5..])), &runs);
    let s = &media.figures.streams[0];
    assert_eq!((s.waited_ms, s.cut_ms, s.cut), (150, 100, Band::Degraded), "150 ms and 100 ms");
    assert_eq!(failures, []);
}

#[test]
fn a_planned_stream_with_no_outcome_fails_the_media_line_with_its_own_text() {
    let mut runs = runs(10_000);
    runs[0].starts.clear();
    let (_, failures) = shaped(&trace(&sent_and_relayed(30, &[])), &runs);
    let said: Vec<String> = failures.iter().map(ToString::to_string).collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("stream 0 of leg A") && said[0].contains("no outcome"), "{said:?}");
}

/// The `media` line's text of `media`, which failed nothing.
fn passing(media: &MediaReport) -> String {
    let line = deciding(media, &RunVerdict::ok("c", "shape"));
    assert_eq!(line.answer, Answer::Pass);
    line.message.unwrap_or_default()
}

#[test]
fn the_media_line_of_a_cell_whose_only_stream_was_not_negotiated_says_so() {
    let mut fold = fold(10);
    told(
        &mut fold,
        vec![
            Event::Out(0, invite(1, false, &sdp("192.0.2.10:40000", "0", ""))),
            Event::In(100, answer(200, "1 INVITE", &sdp("192.0.2.1:30000", "8", ""))),
            Event::Step(100, "s5"),
            Event::Out(200, bye()),
        ],
    );
    let (media, failures) = shaped(&trace(&[]), &folded(fold, 1000));
    assert_eq!(failures, []);
    assert_eq!(
        passing(&media),
        "no stream judged; 1 stream(s) not played (1 for a payload type not negotiated)"
    );
}

#[test]
fn the_media_line_names_the_packets_withheld_while_a_direction_was_closed() {
    let mut runs = runs(10_000);
    for start in &mut runs[0].starts {
        if let Start::Played { withheld, .. } = start {
            *withheld = 5;
        }
    }
    let heard: Vec<u16> = (0..30).collect();
    let (media, failures) = judged(&heard, &runs);
    assert_eq!(failures, []);
    assert_eq!(
        passing(&media),
        "1 stream(s) judged; the most missed at a start 0 ms, the worst loss after it 0 ms; 5 \
         packet(s) withheld while a direction was closed, owed to no one"
    );
}

/// The detail's `media` of the `media` line of `media` under `verdict`.
fn summed(media: &MediaReport, verdict: &RunVerdict) -> (Answer, serde_json::Value) {
    let line = deciding(media, verdict);
    let detail = serde_json::to_value(&line.detail).unwrap();
    (line.answer, detail)
}

#[test]
fn the_media_line_sums_the_media_up_on_a_pass() {
    let heard: Vec<u16> = (0..30).filter(|seq| !(5..17).contains(seq)).collect();
    let (media, failures) = judged(&heard[2..], &runs(10_000));
    assert_eq!(failures, []);
    assert_eq!(
        summed(&media, &RunVerdict::ok("c", "shape")),
        (
            Answer::Pass,
            serde_json::json!({"media": {
                "worst_start_ms": 40, "worst_lost_ms": 240, "band": "degraded", "streams": 1,
                "unheard": 0
            }})
        )
    );
}

#[test]
fn the_media_line_sums_the_media_up_on_a_failure_beside_the_failures_charged() {
    let (media, failures) = judged(&[], &runs(10_000));
    let mut verdict = RunVerdict::ok("c", "shape");
    verdict.failures = failures;
    assert_eq!(
        summed(&media, &verdict),
        (
            Answer::Fail,
            serde_json::json!({"failures": [0], "media": {
                "worst_start_ms": 600, "worst_lost_ms": 0, "band": "failing", "streams": 1,
                "unheard": 1
            }})
        )
    );
}

#[test]
fn a_failing_media_line_sums_up_to_failing_whatever_the_figures() {
    let mut runs = runs(10_000);
    let mut second = runs[0].plan.plays[0].clone();
    second.index = 1;
    runs[0].plan.plays.push(second);
    let all: Vec<u16> = (0..30).collect();
    let (media, failures) = judged(&all, &runs);
    assert!(matches!(failures.as_slice(), [Finding::MediaUnaccounted { .. }]), "{failures:?}");
    let mut verdict = RunVerdict::ok("c", "shape");
    verdict.failures = failures;
    let (answer, detail) = summed(&media, &verdict);
    assert_eq!(answer, Answer::Fail);
    assert_eq!(
        detail["media"],
        serde_json::json!({
            "worst_start_ms": 0, "worst_lost_ms": 0, "band": "failing", "streams": 1, "unheard": 0
        }),
        "the figures normal, the line failing: {detail}"
    );
}

#[test]
fn a_heard_code_other_than_the_one_played_is_nowhere_in_the_report_nor_its_line() {
    const NEVER_PLAYED: u8 = 233;
    let mut runs = runs_with_an_event();
    hearing(&mut runs, 1, vec![heard_code(0xA, NEVER_PLAYED, true)]);
    let (media, failures) = shaped(&with_an_event(&[]), &runs);
    assert_eq!(media.figures.streams[0].events[0].digit, Some(script::EVENT_DIGIT), "sent 1");
    let mut verdict = RunVerdict::ok("c", "shape");
    verdict.failures = failures;
    let report = serde_json::to_string(&media).unwrap();
    let line = serde_json::to_string(&deciding(&media, &verdict)).unwrap();
    for text in [&report, &line] {
        assert!(!text.contains(&NEVER_PLAYED.to_string()), "{text}");
    }
    assert!(report.contains(r#""heard_events":[{"ended":true,"unexpected":true}]"#), "{report}");
}

#[test]
fn the_media_line_of_a_cell_no_stream_was_judged_in_has_no_detail() {
    let (media, _) = shaped(&trace(&[]), &[runs(10_000).remove(1)]);
    assert_eq!(deciding(&media, &RunVerdict::ok("c", "shape")).detail, None);
}

#[test]
fn a_report_stating_none_of_the_longest_run_lost_payload_types_and_events_reads() {
    let mut runs = runs_with_an_event();
    hearing(&mut runs, 1, vec![heard_code(0xA, 1, true)]);
    let (media, _) = judged(&[0, 1, 2, 9, 10], &runs);
    let mut older = serde_json::to_value(&media).unwrap();
    let stream = older["figures"]["streams"][0].as_object_mut().unwrap();
    assert!(stream.remove("longest_lost_ms").is_some() && stream.remove("payload_types").is_some());
    assert!(older["figures"]["legs"][1].as_object_mut().unwrap().remove("heard_events").is_some());
    let read: MediaReport = serde_json::from_value(older).unwrap();
    let s = &read.figures.streams[0];
    assert_eq!((s.longest_lost_ms, s.payload_types.len(), s.events.len()), (0, 0, 0));
    assert_eq!(read.figures.legs[1].heard_events, []);
}

#[test]
fn a_cell_whose_stream_never_played_writes_the_report_it_wrote_before_these_figures() {
    let mut runs = runs(10_000);
    runs[0].starts = vec![Start::Waited { index: 0, due_ms: 500 }];
    let (media, _) = shaped(&trace(&[]), &runs);
    assert_eq!(
        serde_json::to_string_pretty(&media).unwrap() + "\n",
        include_str!("../../tests/fixtures/media/never-played.json"),
        "the text `write` puts in the bundle, as the code before these figures wrote it"
    );
}
