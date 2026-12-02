//! What the copy carries (ADR-0075 §3): a line of the copy is carried where
//! the message as built holds a line of the same header, whatever name form
//! wrote it, with the same value, paired one to one. A carried line may pass
//! the line bound whether an edit names its header or not, and an edit
//! stating a header's current lines is no edit, dropped before any check.

use sip_message::header::HeaderName;

use super::tests::{call_of, config_with, effect, final_of, noted, response_of, rewritten};
use super::*;

/// The node's line bound in these tests.
const NODE_LINE: usize = 100;

/// A line longer than [`NODE_LINE`], as a peer's final may bring.
fn long() -> String {
    "y".repeat(NODE_LINE * 2)
}

/// A `486` to the caller's INVITE carrying `extra`, handed to `point` under
/// a line bound of [`NODE_LINE`]: the final as built and as it left.
fn through(point: OutboundRewrite, extra: &[(&str, &str)]) -> (SipResponse, HandlerResult) {
    let mut config = config_with(point);
    config.parser_limits.max_header_length = NODE_LINE;
    let call = call_of(&config, "carried");
    let built = final_of(&call, 486, extra);
    let effects = vec![effect(OutboundBody::Response(built.clone()), Provenance::Relayed)];
    (built, rewritten(call, effects, &config))
}

/// The lines `resp` carries of the header `name`, in order.
fn lines(resp: &SipResponse, name: &str) -> Vec<String> {
    resp.raw(HeaderName::from(name)).map(str::to_string).collect()
}

/// The final left with `X-Secret` removed, `kept` carried, nothing noted.
#[track_caller]
fn assert_secret_removed(result: &HandlerResult, kept: &str, lines_kept: &[String]) {
    let sent = response_of(result);
    assert!(lines(sent, "X-Secret").is_empty(), "the removal applied");
    assert_eq!(lines(sent, kept), lines_kept, "{kept} carried");
    assert!(noted(result).is_empty(), "nothing noted: {:?}", noted(result));
}

fn removing_the_secret(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::remove("X-Secret")], notes: Vec::new() }
}

/// A long line the message as built writes under a compact name or an odd
/// casing is carried as the copy writes it, under the header's long name:
/// a removal of another header applies.
#[test]
fn a_long_line_is_carried_whatever_name_form_wrote_it() {
    let long = long();
    for name in ["s", "SUBJECT", "x-long"] {
        let (_, result) = through(removing_the_secret, &[(name, &long), ("X-Secret", "s")]);
        assert_secret_removed(&result, name, std::slice::from_ref(&long));
    }
}

fn restating_the_long_line_and_removing_the_secret(_: &Outbound<'_>) -> Rewrite {
    Rewrite {
        edits: vec![Edit::set("X-Long", vec![long()]), Edit::remove("X-Secret")],
        notes: Vec::new(),
    }
}

/// An edit stating a long header's current lines is no edit, dropped before
/// any check: the removal beside it applies, the long line where it was.
#[test]
fn a_restatement_of_a_long_line_beside_a_removal_is_no_edit() {
    let long = long();
    let extra = [("X-Long", long.as_str()), ("X-After", "a"), ("X-Secret", "s")];
    let (_, result) = through(restating_the_long_line_and_removing_the_secret, &extra);
    assert_secret_removed(&result, "X-Long", std::slice::from_ref(&long));
    let sent = response_of(&result);
    let names: Vec<&str> = sent.headers().iter().map(|h| h.name.as_str()).collect();
    let at = |name: &str| names.iter().position(|n| *n == name);
    assert!(at("X-Long") < at("X-After"), "the long line where it was: {names:?}");
}

fn changing_the_short_line(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Long", vec![long(), "b".into()])], notes: Vec::new() }
}

fn adding_a_line_and_removing_the_secret(_: &Outbound<'_>) -> Rewrite {
    Rewrite {
        edits: vec![
            Edit::set("X-Long", vec![long(), "a".into(), "n".into()]),
            Edit::remove("X-Secret"),
        ],
        notes: Vec::new(),
    }
}

fn reordering(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Long", vec!["a".into(), long()])], notes: Vec::new() }
}

/// A header of several lines whose long line an edit states again while it
/// changes, adds or moves another carries the long line: the edit applies.
/// A change of order is a change (RFC 3261 §7.3.1).
#[test]
fn a_header_of_several_lines_carries_its_long_line_through_an_edit() {
    let long = long();
    let extra = [("X-Long", long.as_str()), ("X-Long", "a"), ("X-Secret", "s")];
    let (_, result) = through(changing_the_short_line, &extra);
    assert_eq!(lines(response_of(&result), "X-Long"), [long.clone(), "b".into()]);
    assert!(noted(&result).is_empty(), "nothing noted");
    let (_, result) = through(adding_a_line_and_removing_the_secret, &extra);
    let kept = [long.clone(), "a".into(), "n".into()];
    assert_secret_removed(&result, "X-Long", &kept);
    let (_, result) = through(reordering, &extra);
    assert_eq!(lines(response_of(&result), "X-Long"), ["a".to_string(), long.clone()]);
    assert!(noted(&result).is_empty(), "nothing noted");
}

fn stating_the_long_line_twice(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Long", vec![long(), long()])], notes: Vec::new() }
}

/// The pairing is one to one: a long line the message as built holds once is
/// carried once, so an edit stating it twice adds a line past the bound and
/// the final leaves as built, noted.
#[test]
fn a_long_line_is_carried_once() {
    let long = long();
    let (built, result) = through(stating_the_long_line_twice, &[("X-Long", &long)]);
    assert_eq!(response_of(&result).image(), built.image(), "the final leaves as built");
    assert_eq!(noted(&result), [Noted { face: Face::Originator, note: DISCARDED }]);
}
