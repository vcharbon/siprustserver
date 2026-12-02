use sip_message::SipParserLimits;

use super::tests::{
    call_of, config_with, effect, final_of, noted, request_of, response_of, rewritten,
};
use super::*;
use crate::test_call::caller_of;

/// The lines a head may hold under the default parser limits.
const HEAD_LINES: usize = SipParserLimits::DEFAULT.max_header_lines;

/// `out` handed to `point` as a `486` to the caller's INVITE carrying
/// `extra`: the final as built and as it left, and what was noted.
fn final_through(point: OutboundRewrite, extra: &[(&str, &str)]) -> (SipResponse, HandlerResult) {
    let config = config_with(point);
    let call = call_of(&config, "bound");
    let built = final_of(&call, 486, extra);
    let effects = vec![effect(OutboundBody::Response(built.clone()), Provenance::Relayed)];
    (built, rewritten(call, effects, &config))
}

/// The final left as built, the discard noted once on its face.
#[track_caller]
fn assert_discarded(built: &SipResponse, result: &HandlerResult) {
    assert_eq!(response_of(result).image(), built.image(), "the final leaves as built");
    assert_eq!(noted(result), [Noted { face: Face::Originator, note: DISCARDED }]);
}

/// One edit a name, one line each, past what a head holds.
fn many_edits(_: &Outbound<'_>) -> Rewrite {
    let edits =
        (0..HEAD_LINES + 1).map(|n| Edit::set(format!("X-{n}"), vec!["x".into()])).collect();
    Rewrite { edits, notes: Vec::new() }
}

/// One edit stating more lines than a head holds.
fn many_lines(_: &Outbound<'_>) -> Rewrite {
    let lines = (0..HEAD_LINES + 1).map(|n| n.to_string()).collect();
    Rewrite { edits: vec![Edit::set("X-Many", lines)], notes: Vec::new() }
}

/// Lines that bring the final's head past what a receiving stack reads,
/// each edit and the edit set within it.
fn filling_the_head(out: &Outbound<'_>) -> Rewrite {
    let lines = (0..HEAD_LINES - out.lines.len()).map(|n| n.to_string()).collect();
    Rewrite { edits: vec![Edit::set("X-Fill", lines)], notes: Vec::new() }
}

/// A response's head is held to the lines a receiving stack reads (its
/// parser limits): edits past it, by their count, their lines or the head
/// they make, leave the final as built.
#[test]
fn edits_past_what_a_head_holds_leave_a_response_as_built() {
    for point in [many_edits as OutboundRewrite, many_lines, filling_the_head] {
        let (built, result) = final_through(point, &[]);
        assert_discarded(&built, &result);
    }
}

/// The caller's INVITE re-sent inside its dialog: a request with a To-tag.
fn in_dialog(call: &Call) -> SipRequest {
    let invite = caller_of(call);
    let to = invite.to().clone().with_tag("a-tag");
    invite.thaw().set(to).freeze().expect("an in-dialog request")
}

/// A request inside a dialog is held to the same lines.
#[test]
fn edits_past_what_a_head_holds_leave_an_in_dialog_request_as_built() {
    let config = config_with(filling_the_head);
    let call = call_of(&config, "in-dialog");
    let built = in_dialog(&call);
    let effects = vec![effect(OutboundBody::Request(built.clone()), Provenance::Relayed)];
    let result = rewritten(call, effects, &config);
    assert_eq!(request_of(&result).image(), built.image(), "the request leaves as built");
    assert_eq!(noted(&result), [Noted { face: Face::Originator, note: DISCARDED }]);
}

fn long_line(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Long", vec!["x".repeat(200)])], notes: Vec::new() }
}

/// A line longer than the node's parser limits let a header be leaves the
/// final as built.
#[test]
fn a_line_past_the_parser_limits_leaves_a_response_as_built() {
    let mut config = config_with(long_line);
    config.parser_limits.max_header_length = 100;
    let call = call_of(&config, "long");
    let built = final_of(&call, 486, &[]);
    let effects = vec![effect(OutboundBody::Response(built.clone()), Provenance::Relayed)];
    let result = rewritten(call, effects, &config);
    assert_discarded(&built, &result);
}

fn removing_no_token(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::remove("X B")], notes: Vec::new() }
}

fn removing_nothing_named(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::remove("")], notes: Vec::new() }
}

/// A removal naming no header a message can carry is refused as a set is.
#[test]
fn a_removal_naming_no_token_is_discarded() {
    for point in [removing_no_token as OutboundRewrite, removing_nothing_named] {
        let (built, result) = final_through(point, &[]);
        assert_discarded(&built, &result);
    }
}

fn restating_same(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Same", vec!["v".into()])], notes: Vec::new() }
}

/// An edit stating a header's current lines is no edit: the final leaves
/// as built, its line where it was, nothing noted.
#[test]
fn an_edit_stating_a_headers_current_lines_changes_nothing() {
    let (built, result) = final_through(restating_same, &[("X-Same", "v"), ("X-Kept", "k")]);
    assert_eq!(response_of(&result).image(), built.image(), "the final leaves as built");
    assert!(noted(&result).is_empty(), "nothing noted");
}

fn panicking(_: &Outbound<'_>) -> Rewrite {
    panic!("the embedder's point panics");
}

/// A point that panics is a discard (ADR-0075): every message leaves as
/// built, each noted, and the turn's result goes on.
#[test]
fn a_point_that_panics_leaves_each_message_as_built() {
    let config = config_with(panicking);
    let call = call_of(&config, "panic");
    let first = final_of(&call, 486, &[]);
    let second = final_of(&call, 487, &[]);
    let effects = vec![
        effect(OutboundBody::Response(first.clone()), Provenance::Relayed),
        effect(OutboundBody::Response(second.clone()), Provenance::Relayed),
    ];
    let result = rewritten(call, effects, &config);
    let OutboundBody::Response(left) = &result.effects.outbound[1].body else { unreachable!() };
    assert_eq!(response_of(&result).image(), first.image());
    assert_eq!(left.image(), second.image());
    let panicked = Noted { face: Face::Originator, note: PANICKED };
    assert_eq!(noted(&result), [panicked, panicked]);
}
