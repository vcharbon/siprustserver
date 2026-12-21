//! A PRACK a party sends acknowledges one reliable provisional its leg
//! RECEIVED (RFC 3262 §7.2): the party's stack writes the RAck from that
//! provisional's RSeq. A PRACK stating no RAck of its own, on a leg whose
//! document states no 101–199 carrying RSeq before it, has nothing stated to
//! acknowledge. A warning: an expect that states no RSeq may still receive
//! one, and the stack refuses to build the PRACK only where none arrived.

use std::collections::BTreeSet;

use crate::flow::{Op, Step};
use crate::lint::{at, Index, Report};

pub(super) fn check(index: &Index<'_>, report: &mut Report) {
    let mut rang: BTreeSet<&str> = BTreeSet::new();
    for (_, step) in index.all_steps() {
        if reliable_arrival(step) {
            rang.insert(step.leg.as_str());
        }
        if unanswerable_prack(step) && !rang.contains(step.leg.as_str()) {
            report.warn(
                "prack/no-reliable-provisional",
                at("flow", &step.id),
                format!(
                    "leg {:?} sends a PRACK and states no reliable provisional received before it",
                    step.leg
                ),
                "a PRACK acknowledges a 101-199 carrying RSeq its leg received: state that provisional before it, with its RSeq",
            );
        }
    }
}

/// An `expect` of a 101–199 stating an RSeq, as a header or as present.
fn reliable_arrival(step: &Step) -> bool {
    let rseq = |name: &str| name.eq_ignore_ascii_case("RSeq");
    step.op == Op::Expect
        && step.msg.status.is_some_and(|status| (101..200).contains(&status))
        && (step.msg.headers.iter().any(|h| rseq(&h.name))
            || step.msg.headers_present.iter().any(|name| rseq(name)))
}

/// A PRACK `send` whose RAck its stack has to derive.
fn unanswerable_prack(step: &Step) -> bool {
    step.op == Op::Send
        && step.msg.method.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("PRACK"))
        && !step.msg.headers.iter().any(|h| h.name.eq_ignore_ascii_case("RAck"))
}
