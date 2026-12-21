use sip_message::{SipHeader, SipStr};

use super::stated_text::authored_lines;
use crate::effects::{BufferedObservabilityEffect, HandlerEffects};

fn line(name: &str, value: &str) -> SipHeader {
    SipHeader { name: SipStr::owned(name), value: SipStr::owned(value) }
}

/// RFC 6665 §4.4.4: an `Allow-Events` lists the packages its sender processes
/// SUBSCRIBE for, and the stack sending a service's request refuses every
/// SUBSCRIBE. The line is left out in either form and reported; the rest
/// rides.
#[test]
fn a_service_authored_request_carries_no_allow_events() {
    let mut fx = HandlerEffects::new();
    let lines =
        vec![line("Allow-Events", "refer, presence"), line("u", "dialog"), line("X-Note", "kept")];
    let kept = authored_lines("NOTIFY to a leg", lines, &mut fx);
    let names: Vec<&str> = kept.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, ["X-Note"]);
    let skipped = fx
        .buffered
        .iter()
        .filter(|e| matches!(e, BufferedObservabilityEffect::StatedTextSkipped { .. }))
        .count();
    assert_eq!(skipped, 2, "each Allow-Events line left out is reported");
}
