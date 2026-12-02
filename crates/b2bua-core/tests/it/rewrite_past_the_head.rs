//! A message the stack built past the lines a head holds still takes the
//! rewrite point's edits that make it no worse (ADR-0075 §3): the caller's
//! INVITE carries forty Via lines, the callee's 200 ninety lines more, so the
//! 200 relayed to the caller has 140 lines, past the 132 a head holds under
//! the default parser limits. A point removing one header from it has the
//! header gone from what the turn sends, nothing noted.

use b2bua_core::effects::BufferedObservabilityEffect;
use b2bua_core::rewrite::{Edit, Outbound, Rewrite};
use b2bua_core::turn_driver::{Driver, Step};
use call::message_kind::Face;
use sip_message::header::HeaderName;
use sip_message::parser::custom::scanner::header_block;
use sip_message::SipParserLimits;

/// The header the callee's 200 carries and the point removes.
const REMOVED: &str = "X-Removed";

/// The removal of [`REMOVED`] from every final toward the caller.
fn removing(out: &Outbound<'_>) -> Rewrite {
    if out.face != Face::Originator || out.sent.status.is_none() {
        return Rewrite::default();
    }
    Rewrite { edits: vec![Edit::remove(REMOVED)], notes: Vec::new() }
}

/// `count` lines, each named by `name` and valued by `value` at its place.
fn lines(
    count: usize,
    name: impl Fn(usize) -> String,
    value: impl Fn(usize) -> String,
) -> Vec<(&'static str, &'static str)> {
    (0..count).map(|at| (&*name(at).leak(), &*value(at).leak())).collect()
}

#[test]
fn a_relayed_200_past_the_head_loses_the_header_the_point_removes() {
    let vias = lines(
        40,
        |_| "Via".to_string(),
        |at| format!("SIP/2.0/UDP 192.0.2.{at}:5060;branch=z9hG4bK-hop{at}"),
    );
    let mut answer = lines(89, |at| format!("X-Pad-{at}"), |_| "1".to_string());
    answer.push((REMOVED, "callee"));
    let driver =
        Driver::new().with_caller_lines(&vias).with_config(|c| c.outbound_rewrite = Some(removing));
    let mut session = driver.dial();
    let turn = session.turned(Step::AnswersWith("b-1", 200, answer)).clone();
    let ok = turn.responses_to("a").into_iter().find(|r| r.status() == 200).expect("a 200 to her");
    let head = header_block(ok.image()).expect("a head").lines;
    assert!(head > SipParserLimits::DEFAULT.max_header_lines, "past the head: {head} lines");
    assert!(ok.raw(HeaderName::from(REMOVED)).next().is_none(), "the header is gone");
    let noted = turn
        .result
        .effects
        .buffered
        .iter()
        .filter(|e| matches!(e, BufferedObservabilityEffect::RewriteNoted(_)))
        .count();
    assert_eq!(noted, 0, "nothing noted");
}
