//! The capture's own order pairs each recorded response with the recorded
//! request it answered.

use super::*;

fn request(step: &str, command: &str) -> Recorded {
    Recorded::Request { at: RecordedRequest { step: step.into(), nth: 0 }, command: command.into() }
}

fn response(step: &str, request: &str, stopped: bool) -> Recorded {
    Recorded::Response { step: step.into(), request: request.into(), stopped }
}

/// The step each response of `recorded` answered, one entry per response, in
/// the leg's order.
fn answered(recorded: Vec<Recorded>) -> Vec<(String, Option<String>)> {
    let order: Vec<String> = recorded
        .iter()
        .filter_map(|body| match body {
            Recorded::Response { step, .. } => Some(step.clone()),
            Recorded::Request { .. } => None,
        })
        .collect();
    let paired = pair(recorded);
    order
        .into_iter()
        .map(|step| {
            let counterpart = paired[&step][0].as_ref().map(|at| at.step.clone());
            (step, counterpart)
        })
        .collect()
}

fn answers(pairs: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
    pairs.iter().map(|(step, at)| (step.to_string(), at.map(str::to_string))).collect()
}

/// A play superseded with no report of its own: the next report answers the
/// play that superseded it.
#[test]
fn a_report_answers_the_latest_play_where_the_capture_skipped_one() {
    assert_eq!(
        answered(vec![request("s1", "play"), request("s2", "play"), response("r1", "play", false)]),
        answers(&[("r1", Some("s2"))])
    );
}

/// A `stopped` report sent as the next play arrives answers the play it
/// stopped; the next play's own report answers that play.
#[test]
fn a_stopped_report_answers_the_play_the_next_one_superseded() {
    assert_eq!(
        answered(vec![
            request("s1", "play"),
            request("s2", "play"),
            response("r1", "play", true),
            response("r2", "play", false),
        ]),
        answers(&[("r1", Some("s1")), ("r2", Some("s2"))])
    );
}

/// A report other than `stopped` closes every older open request of its
/// type: a later `stopped` report answers the play after it, never one the
/// capture left unreported.
#[test]
fn a_report_closes_the_older_plays_it_superseded() {
    assert_eq!(
        answered(vec![
            request("s1", "play"),
            request("s2", "play"),
            request("s3", "play"),
            response("r1", "play", false),
            request("s4", "play"),
            request("s5", "play"),
            response("r2", "play", true),
        ]),
        answers(&[("r1", Some("s3")), ("r2", Some("s4"))])
    );
}

/// Two reports other than `stopped` before the type's next request answer
/// the two open plays, oldest first.
#[test]
fn reports_before_the_next_request_answer_the_newest_plays_oldest_first() {
    assert_eq!(
        answered(vec![
            request("s1", "play"),
            request("s2", "play"),
            response("r1", "play", false),
            response("r2", "play", false),
        ]),
        answers(&[("r1", Some("s1")), ("r2", Some("s2"))])
    );
}

/// Two such reports with three plays open answer the newest two, oldest
/// first, and close the oldest.
#[test]
fn reports_fewer_than_the_open_plays_close_the_oldest() {
    assert_eq!(
        answered(vec![
            request("s1", "play"),
            request("s2", "play"),
            request("s3", "play"),
            response("r1", "play", false),
            response("r2", "play", false),
            response("r3", "play", true),
        ]),
        answers(&[("r1", Some("s2")), ("r2", Some("s3")), ("r3", None)])
    );
}

/// Two reports of one step, in body order, pair like two steps' reports.
#[test]
fn two_reports_of_one_step_answer_the_newest_plays_oldest_first() {
    let paired = pair(vec![
        request("s1", "play"),
        request("s2", "play"),
        response("r1", "play", false),
        response("r1", "play", false),
    ]);
    let steps: Vec<Option<&str>> =
        paired["r1"].iter().map(|at| at.as_ref().map(|at| at.step.as_str())).collect();
    assert_eq!(steps, [Some("s1"), Some("s2")]);
}

/// Each command type pairs on its own: a stop's response answers the stop,
/// the stopped play's answers the play, whatever their order.
#[test]
fn each_command_type_pairs_on_its_own() {
    assert_eq!(
        answered(vec![
            request("s1", "play"),
            request("s2", "stop"),
            response("r1", "stop", false),
            response("r2", "play", true),
        ]),
        answers(&[("r1", Some("s2")), ("r2", Some("s1"))])
    );
}

/// A response with no open request of its type answers nothing the capture
/// recorded, whatever other type is open.
#[test]
fn a_response_with_no_open_request_of_its_type_has_no_counterpart() {
    assert_eq!(
        answered(vec![
            request("s1", "play"),
            response("r1", "play", false),
            response("r2", "play", false),
            response("r3", "playcollect", false),
        ]),
        answers(&[("r1", Some("s1")), ("r2", None), ("r3", None)])
    );
}
