use sip_message::header::HeaderName;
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

/// A removal naming no header a message can carry removes nothing: it is
/// dropped before any check, the final leaves as built, nothing noted.
#[test]
fn a_removal_naming_no_token_changes_nothing() {
    for point in [removing_no_token as OutboundRewrite, removing_nothing_named] {
        let (built, result) = final_through(point, &[]);
        assert_eq!(response_of(&result).image(), built.image(), "the final leaves as built");
        assert!(noted(&result).is_empty(), "nothing noted");
    }
}

fn removing_a_secret_and_reason(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::remove("X-Secret"), Edit::remove("Reason")], notes: Vec::new() }
}

/// A removal-only set always applies: on the stack's own `503`, which takes
/// no edit of `Reason` and carries none, the removal of `Reason` is dropped
/// and the removal of the header it carries applies, nothing noted.
#[test]
fn a_removal_only_set_naming_an_absent_header_applies() {
    let config = config_with(removing_a_secret_and_reason);
    let call = call_of(&config, "rm");
    let built = final_of(&call, 503, &[("X-Secret", "s")]);
    let effects = vec![effect(OutboundBody::Response(built), Provenance::Authored)];
    let result = rewritten(call, effects, &config);
    let sent = response_of(&result);
    assert!(sent.raw(HeaderName::from("X-Secret")).next().is_none(), "the removal applied");
    assert!(noted(&result).is_empty(), "nothing noted");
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

/// What a line takes beside its value: the name's separator, `": "`.
const SEPARATOR: usize = 2;

/// The line bound a node's parser limits set in the tests of a node limit.
const NODE_LINE: usize = 100;

/// `Subject` by its compact name `s`, its line at the node's line bound as
/// the edit names it.
fn compact_subject(_: &Outbound<'_>) -> Rewrite {
    let value = "x".repeat(NODE_LINE - "s".len() - SEPARATOR);
    Rewrite { edits: vec![Edit::set("s", vec![value])], notes: Vec::new() }
}

/// The copy is what is measured: a line within the node's line bound under
/// the compact name the edit used is past it as the copy writes it, under
/// the header's long form, and the final leaves as built.
#[test]
fn a_line_is_measured_as_the_copy_writes_it() {
    let mut config = config_with(compact_subject);
    config.parser_limits.max_header_length = NODE_LINE;
    let call = call_of(&config, "compact");
    let built = final_of(&call, 486, &[]);
    let effects = vec![effect(OutboundBody::Response(built.clone()), Provenance::Relayed)];
    let result = rewritten(call, effects, &config);
    assert_discarded(&built, &result);
}

/// `Subject` by its compact name, its line at the first-ingress line bound
/// as the edit names it.
fn compact_subject_at_first_ingress(_: &Outbound<'_>) -> Rewrite {
    let bound = SipParserLimits::DEFAULT.first_ingress.header_length;
    let value = "x".repeat(bound - "s".len() - SEPARATOR);
    Rewrite { edits: vec![Edit::set("s", vec![value])], notes: Vec::new() }
}

/// A new request's line is measured as the copy writes it against the bound
/// its next hop reads it under at first ingress.
#[test]
fn a_new_requests_line_is_measured_as_the_copy_writes_it() {
    let config = config_with(compact_subject_at_first_ingress);
    let call = call_of(&config, "compact-new");
    let built = caller_of(&call);
    assert!(built.to().tag().is_none(), "a new request");
    let effects = vec![effect(OutboundBody::Request(built.clone()), Provenance::Relayed)];
    let result = rewritten(call, effects, &config);
    assert_eq!(request_of(&result).image(), built.image(), "the request leaves as built");
    assert_eq!(noted(&result), [Noted { face: Face::Originator, note: DISCARDED }]);
}

/// Removals of headers the final does not carry, more than a head holds.
fn removing_absent(_: &Outbound<'_>) -> Rewrite {
    let edits = (0..HEAD_LINES * 4).map(|n| Edit::remove(format!("X-Absent-{n}"))).collect();
    Rewrite { edits, notes: Vec::new() }
}

/// Removals of headers the final does not carry are dropped before the edit
/// set is held to what a head may hold: however many, they change nothing.
#[test]
fn removals_of_absent_headers_change_nothing_however_many() {
    let (built, result) = final_through(removing_absent, &[]);
    assert_eq!(response_of(&result).image(), built.image(), "the final leaves as built");
    assert!(noted(&result).is_empty(), "nothing noted");
}

/// How far past the lines a head holds the final the stack built is.
const PAST_THE_HEAD: usize = 8;

/// `X-Pad-<n>` lines enough to bring a final past the lines a head holds.
fn pads() -> Vec<(String, String)> {
    (0..HEAD_LINES + PAST_THE_HEAD).map(|n| (format!("X-Pad-{n}"), "1".to_string())).collect()
}

fn removing_a_pad(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::remove("X-Pad-0")], notes: Vec::new() }
}

fn restating_a_pad(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Pad-1", vec!["2".into()])], notes: Vec::new() }
}

fn adding_a_line(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Added", vec!["1".into()])], notes: Vec::new() }
}

/// An edit set that makes a message no worse is applied: a final the stack
/// built past the lines a head holds loses the header a removal names, and
/// takes a header's new line in place of its old one, nothing noted; an edit
/// that adds a line to it leaves it as built, noted.
#[test]
fn a_final_built_past_the_head_takes_the_edits_that_make_it_no_worse() {
    let pads = pads();
    let extra: Vec<(&str, &str)> = pads.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    let (_, result) = final_through(removing_a_pad, &extra);
    let sent = response_of(&result);
    assert!(sent.raw(HeaderName::from("X-Pad-0")).next().is_none(), "the removal applied");
    assert!(noted(&result).is_empty(), "nothing noted");
    let (_, result) = final_through(restating_a_pad, &extra);
    let sent = response_of(&result);
    let lines: Vec<&str> = sent.raw(HeaderName::from("X-Pad-1")).collect();
    assert_eq!(lines, ["2"], "the new line in place of the old");
    assert!(noted(&result).is_empty(), "nothing noted");
    let (built, result) = final_through(adding_a_line, &extra);
    assert_discarded(&built, &result);
}

/// A line longer than the node's line bound, as a peer's final may bring.
fn longer_than_the_bound() -> String {
    "y".repeat(NODE_LINE * 2)
}

fn setting_a_line_as_long(_: &Outbound<'_>) -> Rewrite {
    let value = "z".repeat(NODE_LINE * 2 - "X-Other".len() + "X-Long".len());
    Rewrite { edits: vec![Edit::set("X-Other", vec![value])], notes: Vec::new() }
}

fn setting_a_short_line(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Other", vec!["z".into()])], notes: Vec::new() }
}

/// A final the stack built with a line past the node's line bound carries
/// that line byte for byte and takes a new line within the bound; a new line
/// past it, however much shorter than the carried one, leaves it as built.
#[test]
fn a_final_built_with_a_long_line_takes_no_new_line_past_the_bound() {
    let long = longer_than_the_bound();
    for (point, applied) in
        [(setting_a_short_line as OutboundRewrite, true), (setting_a_line_as_long, false)]
    {
        let mut config = config_with(point);
        config.parser_limits.max_header_length = NODE_LINE;
        let call = call_of(&config, "long-built");
        let built = final_of(&call, 486, &[("X-Long", &long)]);
        let effects = vec![effect(OutboundBody::Response(built.clone()), Provenance::Relayed)];
        let result = rewritten(call, effects, &config);
        if applied {
            let sent = response_of(&result);
            assert!(sent.raw(HeaderName::from("X-Other")).next().is_some(), "the line applied");
            let carried: Vec<&str> = sent.raw(HeaderName::from("X-Long")).collect();
            assert_eq!(carried, [long.as_str()], "the long line carried as built");
            assert!(noted(&result).is_empty(), "nothing noted");
        } else {
            assert_discarded(&built, &result);
        }
    }
}

/// `count` lines of a kilobyte each.
fn kilobytes(count: usize) -> Vec<String> {
    (0..count).map(|n| format!("{n}{}", "x".repeat(1000))).collect()
}

fn adding_ten_kilobytes(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Added", kilobytes(10))], notes: Vec::new() }
}

fn removing_a_kilobyte(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::remove("X-Big-0")], notes: Vec::new() }
}

/// A final the stack built past the largest UDP payload toward an IP literal
/// takes no edit that makes it larger; one that makes it smaller applies.
#[test]
fn a_final_built_past_the_datagram_takes_no_edit_that_makes_it_larger() {
    let big: Vec<(String, String)> =
        kilobytes(70).into_iter().enumerate().map(|(n, v)| (format!("X-Big-{n}"), v)).collect();
    let extra: Vec<(&str, &str)> = big.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    let (built, result) = final_through(adding_ten_kilobytes, &extra);
    assert!(built.image().len() > sip_message::datagram::MAX_UDP_PAYLOAD, "built past it");
    assert_discarded(&built, &result);
    let (_, result) = final_through(removing_a_kilobyte, &extra);
    let sent = response_of(&result);
    assert!(sent.raw(HeaderName::from("X-Big-0")).next().is_none(), "the removal applied");
    assert!(noted(&result).is_empty(), "nothing noted");
}

fn removing_a_short_line(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::remove("X-A")], notes: Vec::new() }
}

/// A final the stack built past the largest UDP payload under compact names
/// takes a removal that saves fewer bytes than the copy's long names add:
/// the copy is held to the message as the copy writes it.
#[test]
fn a_final_built_past_the_datagram_under_compact_names_takes_a_removal() {
    let compact = [("s", "x"), ("o", "dialog"), ("u", "dialog"), ("X-A", "v")];
    let config = config_with(removing_a_short_line);
    let call = call_of(&config, "compact-datagram");
    let small = final_of(&call, 486, &compact).image().len();
    let fill =
        "f".repeat(sip_message::datagram::MAX_UDP_PAYLOAD + 1 - small - "X-Fill: \r\n".len());
    let extra: Vec<(&str, &str)> = compact.into_iter().chain([("X-Fill", fill.as_str())]).collect();
    let (built, result) = final_through(removing_a_short_line, &extra);
    assert!(built.image().len() > sip_message::datagram::MAX_UDP_PAYLOAD, "built past it");
    let sent = response_of(&result);
    assert!(sent.raw(HeaderName::from("X-A")).next().is_none(), "the removal applied");
    assert!(noted(&result).is_empty(), "nothing noted");
}

fn setting_one_header_twice(_: &Outbound<'_>) -> Rewrite {
    Rewrite {
        edits: vec![Edit::set("X-A", kilobytes(70)), Edit::set("X-A", vec!["small".into()])],
        notes: Vec::new(),
    }
}

/// The edits' own bytes are counted as they stand, a header's last set in
/// place of the ones before it: a header set past the largest UDP payload,
/// then set again small, takes the small line.
#[test]
fn a_header_set_twice_is_counted_by_its_last_set() {
    let (_, result) = final_through(setting_one_header_twice, &[]);
    let lines: Vec<&str> = response_of(&result).raw(HeaderName::from("X-A")).collect();
    assert_eq!(lines, ["small"], "the last set stands");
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
