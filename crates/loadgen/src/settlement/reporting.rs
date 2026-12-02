//! The reporter's record of a finished call: its class and case, its
//! checkpoints and, when its bucket wants one, its sample.

use std::sync::Arc;
use std::time::Duration;

use scenario_harness::CheckNote;

use super::verdict::Audit;
use crate::class::{CallOutcome, ResultClass};
use crate::ctx::CallCtx;
use crate::outcome::{record::final_leg, CallWire};
use crate::report::{CallEvidence, RenderedSample};
use scenario_harness::StepError;

/// What the record states beside the outcome.
pub(super) struct Classed<'a> {
    /// The call ended on an accepted branch before the audit.
    pub(super) accepted: bool,
    /// The call's span from its start to its handover.
    pub(super) e2e: Duration,
    /// The binding banner of its attached case.
    pub(super) banner: Option<&'a str>,
    pub(super) checks: &'a [CheckNote],
}

/// The case of `outcome` ([`CallOutcome::case`], at the call's last phase);
/// a step that drew a wrong final to the INVITE names who sent it, from
/// `wire`'s facts: `.by-<leg>` for a callee leg's final the SUT relayed,
/// `.by-sut` for the SUT's own. The step drew the INVITE's final when it is
/// the INVITE's own goal, or the call was never answered and the final it
/// drew is the INVITE's.
pub(super) fn case_of(outcome: &CallOutcome, ctx: &CallCtx, wire: Option<&CallWire>) -> String {
    let case = outcome.case(ctx.phases().last().map(|(name, _)| *name));
    let (CallOutcome::Step { at, cause: StepError::WrongStatus { got, .. } }, Some(wire)) =
        (outcome, wire)
    else {
        return case;
    };
    let facts = wire.facts();
    let invite_step = matches!(at.goal, Some(("invite" | "invite_template", _)));
    if facts.final_code != Some(*got) || !(invite_step || facts.answered_at_ms.is_none()) {
        return case;
    }
    format!("{case}.by-{}", final_leg(&facts).unwrap_or("sut"))
}

/// Record `outcome` of class `class` with the reporter, under its `case` (the
/// rule, failed check or failed step that keys the sample buckets and the
/// counts). Only a recorded call is a sample: its page states the binding
/// banner and its checks, and a failed one its phase-annotated detail.
pub(super) fn record(
    outcome: &CallOutcome,
    class: &ResultClass,
    case: &str,
    a: &Audit<'_>,
    c: Classed<'_>,
) {
    let checkpoints = a.ctx.take_checkpoints();
    let recorded = a.binder.is_recording();
    let sample = match recorded && a.reporter.wants_sample(a.id, class, case) {
        true => {
            let detail = phase_annotated_detail(outcome.detail(), a.ctx);
            let html =
                a.binder.render_html(a.id, class.is_ok(), c.banner, detail.as_deref(), c.checks);
            html.map(|html| RenderedSample {
                html: Some(Arc::from(html)),
                detail,
                e2e_ms: c.e2e.as_secs_f64() * 1000.0,
            })
        }
        false => None,
    };
    let evidence = CallEvidence { recorded, accepted: c.accepted, sample };
    a.reporter.record(a.id, outcome, case, c.e2e, &checkpoints, evidence);
}

/// A failed call's one-line `detail` with the call's diagnostic notes (the
/// actor settle barrier's open obligations, say) and its lifecycle phase
/// trail (`connected@1234ms, reinvited@…`), so a sampled failing flow says
/// which phase it reached. `None` (an ok call) stays `None`.
fn phase_annotated_detail(detail: Option<String>, ctx: &CallCtx) -> Option<String> {
    let mut detail = detail?;
    let notes = ctx.notes();
    if !notes.is_empty() {
        detail = format!("{detail} [{}]", notes.join("; "));
    }
    let phases = ctx.phases();
    if phases.is_empty() {
        return Some(detail);
    }
    let start = ctx.start_instant();
    let trail = phases
        .iter()
        .map(|(name, at)| format!("{name}@{}ms", at.saturating_duration_since(start).as_millis()))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!("{detail} [phases: {trail}]"))
}

#[cfg(test)]
mod tests {
    use scenario_harness::actor::FailedAt;
    use sip_clock::Clock;

    use super::*;
    use crate::mux::{Datagram, Dir, Lane};

    fn msg(first: &str, cid: &str, cseq: &str, to_tag: &str) -> Vec<u8> {
        let to = if to_tag.is_empty() { String::new() } else { format!(";tag={to_tag}") };
        format!(
            "{first}\r\nVia: SIP/2.0/UDP 127.0.0.1:6000;branch=z9hG4bK-1\r\nCall-ID: {cid}\r\n\
             From: <sip:a@h>;tag=f1\r\nTo: <sip:b@h>{to}\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    }

    /// A wire whose callee leg `bob` answered its INVITE `leg_final` and
    /// whose caller drew `caller_final`.
    fn wire(leg_final: &str, caller_final: &str) -> CallWire {
        let wire = CallWire::new(Clock::test_at(0));
        let tap = wire.tap();
        let (alice, bob) = (Lane::new("192.0.2.1:5060".parse().unwrap(), Some("alice"), None), {
            Lane::new("192.0.2.2:5070".parse().unwrap(), Some("bob"), Some("bob"))
        });
        let sut = "192.0.2.9:5060".parse().unwrap();
        let events = [
            (&alice, Dir::Out, msg("INVITE sip:b@h SIP/2.0", "c1", "1 INVITE", "")),
            (&bob, Dir::In, msg("INVITE sip:q@h SIP/2.0", "b1", "1 INVITE", "")),
            (&bob, Dir::Out, msg(leg_final, "b1", "1 INVITE", "q1")),
            (&alice, Dir::In, msg(caller_final, "c1", "1 INVITE", "t1")),
        ];
        for (lane, dir, raw) in events {
            tap(lane, sut, dir, &Datagram::sniff(&raw));
        }
        wire
    }

    fn wrong(goal: &'static str, got: u16) -> CallOutcome {
        CallOutcome::Step {
            at: FailedAt { who: "alice", goal: Some((goal, 0)), barrier: "established" },
            cause: StepError::WrongStatus {
                who: "alice".into(),
                expected: 488,
                got,
                reason: "x".into(),
            },
        }
    }

    /// A wrong final to the INVITE's own step names who sent it; a wrong
    /// status of a later step names no one, though its code is the INVITE's.
    #[test]
    #[ignore = "slow lane: loadgen"]
    fn only_the_invite_s_wrong_final_names_its_source() {
        let ctx = CallCtx::new();
        let busy = wire("SIP/2.0 486 Busy", "SIP/2.0 486 Busy");
        assert_eq!(
            case_of(&wrong("invite", 486), &ctx, Some(&busy)),
            "alice-invite-0@established.by-bob"
        );
        let own = wire("SIP/2.0 487 Terminated", "SIP/2.0 480 Unavailable");
        assert_eq!(
            case_of(&wrong("invite", 480), &ctx, Some(&own)),
            "alice-invite-0@established.by-sut"
        );
        let answered = wire("SIP/2.0 200 OK", "SIP/2.0 200 OK");
        assert_eq!(
            case_of(&wrong("reinvite", 200), &ctx, Some(&answered)),
            "alice-reinvite-0@established"
        );
    }
}
