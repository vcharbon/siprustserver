//! Which INVITE a final a send step scripts answers, whether that INVITE
//! already has its final (RFC 3261 §17.2.1: one per server transaction),
//! whether the flow scripts the ACK a non-2xx final is owed (§17.1.1.3), and
//! whether it scripts the final a CANCEL it took is owed (§9.2).
//!
//! A scripted final answers the INVITE its leg took at the last `expect` of an
//! INVITE ahead of it on that leg; the ladder names that INVITE through the
//! step its arrival was attributed to. Until it arrives the final answers
//! nothing yet, so it is neither moot nor an answer to any CANCEL.

use pivot_schema::bundle::{Dir, RecordedMessage};
use sip_message::{Method, SipMessage, SipParser};

use crate::plan::{CompiledStep, Discriminator};

/// Whether `step` sends a final response to an INVITE.
pub fn is_final_to_invite(step: &CompiledStep) -> bool {
    step.is_send() && names_invite_final(step)
}

fn names_invite_final(step: &CompiledStep) -> bool {
    matches!(&step.discriminator,
        Discriminator::Response { status, cseq_method: Some(method) }
            if *status >= 200 && Method::from_wire(method) == Method::Invite)
}

/// Whether `step` takes an INVITE.
fn takes_invite(step: &CompiledStep) -> bool {
    step.is_expect()
        && matches!(&step.discriminator, Discriminator::Request { method }
            if Method::from_wire(method) == Method::Invite)
}

/// Whether `step` takes a final response to an INVITE.
fn takes_invite_final(step: &CompiledStep) -> bool {
    step.is_expect() && names_invite_final(step)
}

/// The CSeq of the INVITE the final `steps[at]` answers, read off `ladder` (its
/// leg's recording). `None` while that INVITE has not arrived, or where no
/// step ahead of it takes one.
pub fn answered_invite(
    reader: &dyn SipParser,
    steps: &[&CompiledStep],
    at: usize,
    ladder: &[RecordedMessage],
) -> Option<u32> {
    let leg = &steps.get(at)?.leg;
    let took = steps[..at].iter().rev().find(|s| &s.leg == leg && takes_invite(s))?;
    ladder
        .iter()
        .filter(|m| m.dir == Dir::In && m.step.as_deref() == Some(took.id.as_str()))
        .find_map(|m| match reader.parse(m.wire()).ok()? {
            SipMessage::Request(r) => Some(r.cseq().seq()),
            SipMessage::Response(_) => None,
        })
}

/// Whether `ladder`'s leg already sent a final to its INVITE CSeq `cseq`; under
/// the fork whose To-tag is `fork_tag`, a final that fork sent. Each fork of a
/// forked INVITE is its own UAS, so a later fork's own 2xx is a final of its
/// own (RFC 3261 §13.2.2.4), never a second final of the first fork's.
pub fn invite_answered(
    reader: &dyn SipParser,
    ladder: &[RecordedMessage],
    cseq: u32,
    fork_tag: Option<&str>,
) -> bool {
    ladder.iter().filter(|m| m.dir == Dir::Out).any(|m| {
        matches!(reader.parse(m.wire()).ok(), Some(SipMessage::Response(r))
            if r.status() >= 200
                && r.cseq().seq() == cseq
                && *r.cseq().method() == Method::Invite
                && fork_tag.is_none_or(|tag| r.to().tag() == Some(tag)))
    })
}

/// The non-2xx final `leg`'s flow still owes its INVITE CSeq `cseq`: the first
/// pending (`!complete`) scripted final answering that INVITE, where it
/// rejects. `None` where none is pending or that final is a 2xx — a CANCELled
/// INVITE is never answered 2xx (§9.2).
pub fn pending_reject<'s>(
    reader: &dyn SipParser,
    steps: &[&'s CompiledStep],
    leg: &str,
    cseq: u32,
    ladder: &[RecordedMessage],
    complete: impl Fn(&str) -> bool,
) -> Option<&'s CompiledStep> {
    let (_, step) = steps.iter().copied().enumerate().find(|(at, s)| {
        s.leg == leg
            && is_final_to_invite(s)
            && !complete(&s.id)
            && answered_invite(reader, steps, *at, ladder) == Some(cseq)
    })?;
    matches!(&step.discriminator, Discriminator::Response { status, .. } if *status >= 300)
        .then_some(step)
}

/// Whether `ladder`'s leg sent a non-2xx final to its INVITE CSeq `cseq`: the
/// server transaction an ACK with that CSeq belongs to, hop by hop (RFC 3261
/// §17.2.1).
pub fn rejected(reader: &dyn SipParser, ladder: &[RecordedMessage], cseq: u32) -> bool {
    ladder.iter().filter(|m| m.dir == Dir::Out).any(|m| {
        matches!(reader.parse(m.wire()).ok(), Some(SipMessage::Response(r))
            if r.status() >= 300
                && r.cseq().seq() == cseq
                && *r.cseq().method() == Method::Invite)
    })
}

/// Whether `leg`'s flow scripts the ACK to the reject it sent its INVITE CSeq
/// `cseq`: a pending (`!complete`) ACK `expect` on the leg behind the step that
/// took that INVITE, before the next step taking one. An INVITE no step took
/// has no scripted ACK.
pub fn scripts_reject_ack(
    reader: &dyn SipParser,
    steps: &[&CompiledStep],
    leg: &str,
    cseq: u32,
    ladder: &[RecordedMessage],
    complete: impl Fn(&str) -> bool,
) -> bool {
    let took = ladder.iter().filter(|m| m.dir == Dir::In).find_map(|m| {
        let step = m.step.as_deref()?;
        match reader.parse(m.wire()).ok()? {
            SipMessage::Request(r) if *r.method() == Method::Invite && r.cseq().seq() == cseq => {
                Some(step.to_string())
            }
            _ => None,
        }
    });
    let Some(took) = took else { return false };
    let Some(at) = steps.iter().position(|s| s.id == took) else { return false };
    steps[at + 1..].iter().filter(|s| s.leg == leg).take_while(|s| !takes_invite(s)).any(|s| {
        s.is_expect()
            && !complete(&s.id)
            && matches!(&s.discriminator, Discriminator::Request { method }
                    if Method::from_wire(method) == Method::Ack)
    })
}

/// Whether `leg`'s flow scripts the ACK to the non-2xx INVITE final its step
/// `took` took or was retired by: a pending (`!complete`) ACK `send` on the leg
/// behind that step, before the next step sending an INVITE. An ACK in an
/// `alt` branch that never runs stays pending, so it counts as scripted.
/// `stray` is a final to an INVITE stated beside the leg's own (§11): its ACK
/// comes before the next final the leg takes, which the ACK behind is of.
pub fn scripts_final_ack(
    steps: &[&CompiledStep],
    leg: &str,
    took: &str,
    stray: bool,
    complete: impl Fn(&str) -> bool,
) -> bool {
    let Some(at) = steps.iter().position(|s| s.id == took) else { return false };
    let is_method = |s: &CompiledStep, wanted: Method| {
        matches!(&s.discriminator, Discriminator::Request { method }
            if Method::from_wire(method) == wanted)
    };
    steps[at + 1..]
        .iter()
        .filter(|s| s.leg == leg)
        .take_while(|s| !(s.is_send() && is_method(s, Method::Invite)))
        .take_while(|s| !(stray && takes_invite_final(s)))
        .any(|s| s.is_send() && !complete(&s.id) && is_method(s, Method::Ack))
}

/// Whether `leg`'s flow scripts the final to the CANCEL its step `took` took
/// (RFC 3261 §9.2): a pending (`!complete`) `send` of a final to a CANCEL on
/// the leg behind that step, before the next step taking a CANCEL; a 2xx
/// naming no CSeq method answers the newest request taken, the CANCEL, and
/// counts too. An answer in an `alt` branch that never runs stays pending,
/// so it counts as scripted.
pub fn scripts_cancel_final(
    steps: &[&CompiledStep],
    leg: &str,
    took: &str,
    complete: impl Fn(&str) -> bool,
) -> bool {
    let Some(at) = steps.iter().position(|s| s.id == took) else { return false };
    let takes_cancel = |s: &CompiledStep| {
        s.is_expect()
            && matches!(&s.discriminator, Discriminator::Request { method }
                if Method::from_wire(method) == Method::Cancel)
    };
    let answers_cancel = |s: &CompiledStep| {
        s.is_send()
            && match &s.discriminator {
                Discriminator::Response { status, cseq_method: Some(method) } => {
                    *status >= 200 && Method::from_wire(method) == Method::Cancel
                }
                Discriminator::Response { status, cseq_method: None } => {
                    (200..300).contains(status)
                }
                _ => false,
            }
    };
    steps[at + 1..]
        .iter()
        .filter(|s| s.leg == leg)
        .take_while(|s| !takes_cancel(s))
        .any(|s| answers_cancel(s) && !complete(&s.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::Plan;
    use crate::recording::Recording;

    fn plan(flow: &str) -> Plan {
        let text = format!(
            r#"{{
              "pivot_version": 3,
              "case": {{ "id": "t", "title": "t", "family": "transparent", "variant": "repro",
                        "origin": "authored", "lanes": {{ "upstream-fake": "ok" }} }},
              "identities": [ {{ "name": "caller", "kind": "external-caller", "forms": ["private"] }} ],
              "calls": [ {{ "id": "c1", "caller_leg": "A", "attempts": [
                 {{ "branch": 0, "position": 0, "leg": "B", "callee": {{ "identity": "caller" }} }} ] }} ],
              "endpoints": [ {{ "id": "ep0", "observed": "127.0.0.1:5060", "side": "peer", "binding": "dedicated" }} ],
              "actors": [ {{ "id": "uac1", "kind": "uac", "endpoint": "ep0" }},
                          {{ "id": "uas1", "kind": "uas", "endpoint": "ep0" }} ],
              "legs": [ {{ "id": "A", "actor": "uac1", "dir": "out" }},
                        {{ "id": "B", "actor": "uas1", "dir": "in" }} ],
              "flow": {flow},
              "postconditions": {{ "cdr": {{ "absent": "unit test" }} }},
              "timing": {{ "expect_budget_ms": 1000, "settle_budget_ms": 1000 }}
            }}"#
        );
        let document = pivot_schema::PivotV3::from_json(&text).expect("the fixture parses");
        Plan::compile(document).expect("the fixture compiles")
    }

    const D: &str = r#"{"ms":0,"from":"trigger","compressible":true,"timer_linked":false}"#;

    fn take(id: &str) -> String {
        format!(
            r#"{{"id":"{id}","leg":"B","op":"expect","check":"record","msg":{{"method":"INVITE"}},"delay":{D}}}"#
        )
    }

    fn answer(id: &str, status: u16) -> String {
        format!(
            r#"{{"id":"{id}","leg":"B","op":"send","msg":{{"status":{status},"cseq-method":"INVITE"}},"delay":{D}}}"#
        )
    }

    fn invite(cseq: u32, to_tag: Option<&str>) -> String {
        let tag = to_tag.map(|t| format!(";tag={t}")).unwrap_or_default();
        format!(
            "INVITE sip:bob@127.0.0.1:5080 SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-{cseq}\r\n\
             From: <sip:alice@example.test>;tag=a1\r\n\
             To: <sip:bob@example.test>{tag}\r\n\
             Call-ID: call-b\r\n\
             CSeq: {cseq} INVITE\r\n\
             Content-Length: 0\r\n\r\n"
        )
    }

    fn final_to(status: u16, cseq: u32) -> String {
        format!(
            "SIP/2.0 {status} Whatever\r\nContact: <sip:fixture@192.0.2.98>\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-{cseq}\r\n\
             From: <sip:alice@example.test>;tag=a1\r\n\
             To: <sip:bob@example.test>;tag=b1\r\n\
             Call-ID: call-b\r\n\
             CSeq: {cseq} INVITE\r\n\
             Content-Length: 0\r\n\r\n"
        )
    }

    /// Leg B's ladder: `(dir, raw, step)` in wire order.
    fn ladder(entries: &[(Dir, String, Option<&str>)]) -> Vec<RecordedMessage> {
        let recording = Recording::new(std::sync::Arc::new(sip_message::CustomParser::built()));
        recording.declare("B");
        for (at, (dir, raw, step)) in entries.iter().enumerate() {
            recording.push("B", *dir, at as u64, raw.clone(), *step, None);
        }
        recording.legs().remove("B").expect("the leg was recorded")
    }

    /// Two INVITEs on one leg: the reject the flow scripts behind the SECOND
    /// answers that one, and is no answer owed the first.
    #[test]
    fn a_reject_answers_the_invite_its_own_expect_took() {
        let flow =
            format!("[{},{},{},{}]", take("t1"), answer("r1", 200), take("t2"), answer("r2", 486));
        let plan = plan(&flow);
        let steps = plan.steps();
        let rec = ladder(&[
            (Dir::In, invite(1, None), Some("t1")),
            (Dir::Out, final_to(200, 1), Some("r1")),
            (Dir::In, invite(2, Some("b1")), Some("t2")),
        ]);
        let done = |id: &str| id != "r2";
        assert_eq!(answered_invite(&sip_message::CustomParser::new(), &steps, 3, &rec), Some(2));
        assert!(
            pending_reject(&sip_message::CustomParser::new(), &steps, "B", 1, &rec, done).is_none(),
            "r2 answers CSeq 2, not 1"
        );
        assert_eq!(
            pending_reject(&sip_message::CustomParser::new(), &steps, "B", 2, &rec, done)
                .map(|s| s.id.as_str()),
            Some("r2")
        );
    }

    /// A scripted final whose INVITE has not arrived answers nothing yet: it is
    /// no answer to the INVITE before it, already answered — so not moot.
    #[test]
    fn a_final_whose_invite_has_not_arrived_answers_nothing_yet() {
        let flow =
            format!("[{},{},{},{}]", take("t1"), answer("r1", 200), take("t2"), answer("r2", 488));
        let plan = plan(&flow);
        let steps = plan.steps();
        let rec = ladder(&[
            (Dir::In, invite(1, None), Some("t1")),
            (Dir::Out, final_to(200, 1), Some("r1")),
        ]);
        assert_eq!(
            answered_invite(&sip_message::CustomParser::new(), &steps, 3, &rec),
            None,
            "t2's INVITE is still to come"
        );
        let moot = answered_invite(&sip_message::CustomParser::new(), &steps, 3, &rec)
            .is_some_and(|c| invite_answered(&sip_message::CustomParser::new(), &rec, c, None));
        assert!(!moot, "r2 answers nothing yet: it stays to be composed, loudly");
        assert!(invite_answered(&sip_message::CustomParser::new(), &rec, 1, None));
        assert!(!invite_answered(&sip_message::CustomParser::new(), &rec, 2, None));
    }

    /// A fork's own final is told by its To-tag: the 2xx one fork sent leaves
    /// the INVITE unanswered under another fork's tag (RFC 3261 §13.2.2.4).
    #[test]
    fn a_fork_s_final_answers_only_under_its_own_tag() {
        let rec = ladder(&[
            (Dir::In, invite(1, None), Some("t1")),
            (Dir::Out, final_to(200, 1), Some("r1")),
        ]);
        assert!(
            invite_answered(&sip_message::CustomParser::new(), &rec, 1, Some("b1")),
            "the fork tagged b1 answered"
        );
        assert!(
            !invite_answered(&sip_message::CustomParser::new(), &rec, 1, Some("b2")),
            "the fork tagged b2 has not"
        );
        assert!(
            invite_answered(&sip_message::CustomParser::new(), &rec, 1, None),
            "the leg as a whole has"
        );
    }

    fn ack_expect(id: &str) -> String {
        format!(
            r#"{{"id":"{id}","leg":"B","op":"expect","check":"record","msg":{{"method":"ACK"}},"delay":{D}}}"#
        )
    }

    /// The ACK to a reject is scripted only by an ACK `expect` between the step
    /// that took its INVITE and the next one taking an INVITE.
    #[test]
    fn a_reject_ack_is_scripted_only_inside_its_invites_window() {
        let flow = format!(
            "[{},{},{},{},{}]",
            take("t1"),
            answer("r1", 486),
            take("t2"),
            answer("r2", 487),
            ack_expect("a2")
        );
        let plan = plan(&flow);
        let steps = plan.steps();
        let rec = ladder(&[
            (Dir::In, invite(1, None), Some("t1")),
            (Dir::Out, final_to(486, 1), Some("r1")),
            (Dir::In, invite(2, None), Some("t2")),
            (Dir::Out, final_to(487, 2), Some("r2")),
        ]);
        let pending = |id: &str| id != "a2";
        assert!(
            rejected(&sip_message::CustomParser::new(), &rec, 1)
                && rejected(&sip_message::CustomParser::new(), &rec, 2)
        );
        assert!(
            !scripts_reject_ack(&sip_message::CustomParser::new(), &steps, "B", 1, &rec, pending),
            "a2 is t2's, not t1's"
        );
        assert!(scripts_reject_ack(
            &sip_message::CustomParser::new(),
            &steps,
            "B",
            2,
            &rec,
            pending
        ));
        assert!(
            !scripts_reject_ack(&sip_message::CustomParser::new(), &steps, "B", 2, &rec, |_| true),
            "a2 already took its ACK"
        );
        assert!(
            !scripts_reject_ack(&sip_message::CustomParser::new(), &steps, "B", 3, &rec, pending),
            "no step took CSeq 3"
        );
    }

    fn on_a(step: String) -> String {
        step.replace(r#""leg":"B""#, r#""leg":"A""#)
    }

    fn send_request(id: &str, method: &str) -> String {
        on_a(format!(
            r#"{{"id":"{id}","leg":"B","op":"send","msg":{{"method":"{method}"}},"delay":{D}}}"#
        ))
    }

    fn expect_final(id: &str, status: u16) -> String {
        on_a(format!(
            r#"{{"id":"{id}","leg":"B","op":"expect","check":"record","msg":{{"status":{status},"cseq-method":"INVITE"}},"delay":{D}}}"#
        ))
    }

    /// The ACK to a final a step took is scripted only by an ACK `send` on the
    /// same leg between that step and the leg's next INVITE.
    #[test]
    fn a_final_ack_is_scripted_only_before_the_leg_s_next_invite() {
        let flow = format!(
            "[{},{},{},{},{},{},{}]",
            send_request("i1", "INVITE"),
            expect_final("f1", 486),
            take("t1"),
            send_request("i2", "INVITE"),
            expect_final("f2", 486),
            answer("r1", 200),
            send_request("k2", "ACK")
        );
        let plan = plan(&flow);
        let steps = plan.steps();
        let pending = |id: &str| id != "k2";
        assert!(!scripts_final_ack(&steps, "A", "f1", false, pending), "k2 is behind i2, not f1's");
        assert!(scripts_final_ack(&steps, "A", "f2", false, pending));
        assert!(!scripts_final_ack(&steps, "A", "f2", false, |_| true), "k2 already ran");
        assert!(!scripts_final_ack(&steps, "B", "f2", false, pending), "another leg's ACK");
        assert!(!scripts_final_ack(&steps, "A", "nope", false, pending), "no such step");
    }

    /// §9.2: a scripted 2xx is no answer to a CANCELled INVITE.
    #[test]
    fn a_pending_2xx_is_no_reject() {
        let flow = format!("[{},{}]", take("t1"), answer("r1", 200));
        let plan = plan(&flow);
        let steps = plan.steps();
        let rec = ladder(&[(Dir::In, invite(1, None), Some("t1"))]);
        assert!(pending_reject(&sip_message::CustomParser::new(), &steps, "B", 1, &rec, |_| false)
            .is_none());
    }

    fn take_cancel(id: &str) -> String {
        format!(
            r#"{{"id":"{id}","leg":"B","op":"expect","check":"record","msg":{{"method":"CANCEL"}},"delay":{D}}}"#
        )
    }

    fn answer_cancel(id: &str) -> String {
        format!(
            r#"{{"id":"{id}","leg":"B","op":"send","msg":{{"status":200,"cseq-method":"CANCEL"}},"delay":{D}}}"#
        )
    }

    /// The final a taken CANCEL is owed is scripted by a pending answer to a
    /// CANCEL behind it, and only up to the next CANCEL the leg takes: an
    /// answer behind that one is the next CANCEL's.
    #[test]
    fn a_cancel_final_is_scripted_up_to_the_next_cancel_taken() {
        let answered = format!("[{},{},{}]", take("t1"), take_cancel("c1"), answer_cancel("a1"));
        let plan_answered = plan(&answered);
        let steps = plan_answered.steps();
        assert!(scripts_cancel_final(&steps, "B", "c1", |_| false));
        assert!(!scripts_cancel_final(&steps, "B", "c1", |id| id == "a1"), "a1 already sent");
        let unanswered = format!(
            "[{},{},{},{},{}]",
            take("t1"),
            take_cancel("c1"),
            answer("r1", 487),
            take_cancel("c2"),
            answer_cancel("a2")
        );
        let plan_unanswered = plan(&unanswered);
        let steps = plan_unanswered.steps();
        assert!(!scripts_cancel_final(&steps, "B", "c1", |_| false), "a2 answers c2");
        assert!(scripts_cancel_final(&steps, "B", "c2", |_| false));
    }

    /// A 2xx naming no CSeq method behind the taken CANCEL answers the newest
    /// request the leg took, the CANCEL: scripted. A reject naming none is
    /// the INVITE's, never the CANCEL's.
    #[test]
    fn a_2xx_naming_no_method_behind_the_cancel_answers_it() {
        let bare = |id: &str, status: u16| {
            format!(
                r#"{{"id":"{id}","leg":"B","op":"send","msg":{{"status":{status}}},"delay":{D}}}"#
            )
        };
        let flow = format!("[{},{},{}]", take("t1"), take_cancel("c1"), bare("a1", 200));
        let plan_answered = plan(&flow);
        assert!(scripts_cancel_final(&plan_answered.steps(), "B", "c1", |_| false));
        let flow = format!("[{},{},{}]", take("t1"), take_cancel("c1"), bare("r1", 487));
        let plan_rejected = plan(&flow);
        assert!(!scripts_cancel_final(&plan_rejected.steps(), "B", "c1", |_| false));
    }
}
