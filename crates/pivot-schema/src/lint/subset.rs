//! The generator subset gate: what a CAPTURED document may contain.
//!
//! The format is one superset covering a replayed capture and a hand-written
//! test. That is only safe while the two stay distinguishable, and the way they
//! stay distinguishable is that a capture may carry nothing a capture cannot
//! justify. A packet trace shows what DID happen once; it never shows that an
//! absence was tolerable, that two orders were both acceptable, or that a value
//! should be read from a dialog at run time. A generator emitting `optional` or
//! a run-time accessor has inferred something, and inference belongs to a human
//! whose reasoning is reviewable — so the two exemptions below are the two the
//! generator puts ON THE PAGE. A tolerated caller-facing PROVISIONAL passes when
//! the document names the pass that derived it ([`SURPLUS_PROVISIONAL_FLAG`],
//! §6.9): the trace shows the platform emitting more provisionals toward the
//! caller than it took from the callee, and a surplus answering to no peer
//! emission is exactly the absence a relaying SUT is entitled to.
//! A `num:` composition is the one accessor a
//! capture DOES justify: it resolves statically through the identities and dial
//! forms the document itself declares, which is what makes a captured number
//! portable across lanes (§8.5).
//!
//! The gate runs the other way too: a captured document must carry what a
//! capture DOES justify — its provenance, its coordinates, its span — so a
//! document that lost them is caught here rather than at confrontation.

use std::collections::{BTreeMap, BTreeSet};

use crate::accessor::Accessor;
use crate::as_sent;
use crate::flow::FlowNode;
use crate::lint::strings::{deviation_strings, postcondition_strings, step_strings};
use crate::lint::{at, Index, Report};

pub(super) fn check(index: &Index<'_>, report: &mut Report) {
    if index.is_capture() {
        authored_constructs(index, report);
        capture_evidence(index, report);
    } else {
        for (_, step) in index.all_steps() {
            if step.observed.is_some() {
                report.warn(
                    "authored/observed-present",
                    at("flow", &step.id),
                    "an authored step carries a capture coordinate",
                    "`observed` pairs a step with a captured message; drop it, or state `origin: capture`",
                );
            }
        }
    }
}

fn authored_constructs(index: &Index<'_>, report: &mut Report) {
    let refuse = |report: &mut Report, rule: &'static str, path: String, what: &str| {
        report.error(
            rule,
            path,
            format!("a captured document carries {what}"),
            "a capture cannot justify it; author the case with `origin: authored`, or drop it",
        );
    };

    // Correlation cuts a case per call, so a capture yields one DOCUMENT per
    // call — several files per capture. `calls[]` plurality is the authored
    // construct that makes a call-limiter test expressible, and nothing a
    // packet trace shows asks for it.
    if index.pivot.calls.len() > 1 {
        report.error(
            "subset/several-calls",
            "calls",
            format!("a captured document plays {} calls", index.pivot.calls.len()),
            "a pcap yields one document per call; cut a case per call, or state `origin: authored`",
        );
    }
    // The ONE background shape a generated document states: the replaying SUT's
    // in-dialog OPTIONS audit, answered 200, asserting nothing. Anything else a
    // capture cannot justify — a count is an authored assertion, another method
    // or status an authored behaviour.
    for actor in &index.pivot.actors {
        for policy in &actor.background {
            let audit_shape = policy.r#match.method.eq_ignore_ascii_case("OPTIONS")
                && policy.respond.status == 200
                && policy.count.is_none();
            if !audit_shape {
                refuse(
                    report,
                    "subset/background",
                    at("actors", &actor.id),
                    "a background policy beyond the OPTIONS-audit shape (OPTIONS, 200, no count)",
                );
            }
        }
    }
    for node in &index.pivot.flow {
        let path = at("flow", node.id());
        match node {
            FlowNode::Alt(_) => refuse(report, "subset/alt", path.clone(), "an `alt`"),
            FlowNode::Unordered(_) => {
                refuse(report, "subset/unordered", path.clone(), "an `unordered` group")
            }
            FlowNode::Inject(_) => refuse(report, "subset/inject", path.clone(), "an `inject`"),
            FlowNode::Message(_) => {}
        }
        if !node.after().is_empty() {
            refuse(report, "subset/after", path, "an `after` ordering");
        }
    }
    // The ONE tolerated absence a capture justifies (§6.9): a
    // caller-facing PROVISIONAL beyond the peer emissions that anchor it, on a
    // document that SAYS it derived one. The flag is what puts the inference in
    // front of a reviewer, which is the whole of what this gate asks (module
    // doc); the shape bound is what keeps the exemption from covering anything
    // else the generator might one day tolerate silently.
    let declared = index
        .pivot
        .case
        .annotations
        .as_ref()
        .is_some_and(|a| a.flags.iter().any(|f| f.kind == SURPLUS_PROVISIONAL_FLAG));
    for (_, step) in index.all_steps() {
        let path = at("flow", &step.id);
        if step.optional && !(declared && provisional_expect_shape(step)) {
            refuse(report, "subset/optional", path.clone(), "an optional expectation");
        }
        if !step.checks.is_empty() {
            refuse(report, "subset/checks", path.clone(), "inline field checks");
        }
        if step.awaits.is_some() {
            refuse(report, "subset/awaits", path.clone(), "a lane event a send awaits");
        }
        // Every string a step carries, from the one inventory the accessor
        // validator reads: a run-time accessor hidden in a frozen tier-2 ref is
        // exactly as unjustifiable as one in a header value. A `num:`
        // composition passes — the capture justifies it (module doc).
        for found in step_strings(step) {
            if Accessor::run_time_in(found.text) {
                refuse(
                    report,
                    "subset/accessor",
                    format!("{path}.{}", found.field),
                    "a run-time accessor",
                );
            }
        }
    }
    if let Some(postconditions) = &index.pivot.postconditions {
        let has_inline = matches!(
            postconditions.call_records(),
            Ok(Some(records)) if !records.checks.is_empty()
        );
        if !postconditions.checks.is_empty() || has_inline {
            refuse(
                report,
                "subset/postcondition-checks",
                "postconditions".to_string(),
                "postcondition field checks",
            );
        }
        if postconditions.silent_ms.is_some() {
            refuse(report, "subset/silent", "postconditions".to_string(), "a stated silence");
        }
        for found in postcondition_strings(postconditions) {
            if Accessor::run_time_in(found.text) {
                refuse(
                    report,
                    "subset/accessor",
                    format!("postconditions.{}", found.field),
                    "a run-time accessor",
                );
            }
        }
    }
    for deviation in &index.pivot.deviations {
        let path = at("deviations", &deviation.id);
        if as_sent::is_as_sent(&deviation.kind) {
            refuse(report, "subset/as-sent", path.clone(), "a message stated as it is sent");
        }
        for found in deviation_strings(deviation) {
            if Accessor::run_time_in(found.text) {
                refuse(
                    report,
                    "subset/accessor",
                    format!("{path}.{}", found.field),
                    "a run-time accessor",
                );
            }
        }
        if matches!(deviation.value, Some(crate::deviation::CseqValue::Relative(_))) {
            refuse(report, "subset/accessor", path, "a CSeq relative to a run-time value");
        }
    }
}

/// The flag the surplus-provisional pass is obliged to write beside what it
/// stamped, so an `optional` in a captured document is never silent.
const SURPLUS_PROVISIONAL_FLAG: &str = "provisional-expect-surplus-tolerated";

/// The flag the relay-deficit pass is obliged to write beside what it derived,
/// so a second step on one capture coordinate is never silent (§6.9).
const DERIVED_PROVISIONAL_FLAG: &str = "relayed-provisional-expect-derived";

/// The flag the far-side pass is obliged to write beside what it transcribed
/// onto a leg the vantage lost past its 2xx: the other leg's in-dialog INVITE,
/// its 2xx and its ACK, whichever party sent the INVITE, each naming the
/// message it copies (§6.9).
const FAR_SIDE_REINVITE_FLAG: &str = "far-side-reinvite-derived";

/// The flag the owed-ACK pass is obliged to write beside the ACK it expects
/// where the capture holds none: the SUT acknowledges a 2xx whose dialog a
/// BYE ended first (§6.3), and that step names no captured message.
const OWED_ACK_FLAG: &str = "owed-ack-expected";

/// The step ids an owed-ACK flag's detail names, each written `<id> (leg …`.
fn owed_ack_ids(detail: &str) -> BTreeSet<&str> {
    let heads: Vec<&str> = detail.split(" (leg ").collect();
    let named = heads.len().saturating_sub(1);
    heads[..named]
        .iter()
        .filter_map(|head| head.rsplit(' ').next())
        .filter(|id| !id.is_empty())
        .collect()
}

/// Whether a step has the shape the owed-ACK exemption is bounded to: an
/// in-dialog automatic ACK expectation.
fn owed_ack_shape(step: &crate::flow::Step) -> bool {
    matches!(step.op, crate::flow::Op::Expect)
        && step.auto
        && step.in_dialog
        && step.msg.status.is_none()
        && step.msg.method.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("ACK"))
}

/// Whether a step has the shape both provisional exemptions are bounded to: an
/// `expect` of a provisional response. 100 is the stack's own and never
/// relayed, so it is outside the rules exactly as it is outside their passes.
fn provisional_expect_shape(step: &crate::flow::Step) -> bool {
    matches!(step.op, crate::flow::Op::Expect)
        && step.msg.status.is_some_and(|status| status > 100 && status < 200)
}

/// Whether a step has one of the three message shapes the far-side pass pairs
/// across the legs, and no other: an in-dialog INVITE request, an in-dialog
/// 2xx to INVITE, or an in-dialog automatic ACK. Either half of a pair may be
/// the one listed second, and both halves have the shape; the gate reads the
/// pair's legs and ops itself.
fn far_side_shape(step: &crate::flow::Step) -> bool {
    if !step.in_dialog {
        return false;
    }
    let method = step.msg.method.as_deref().map(str::to_ascii_uppercase);
    match (method.as_deref(), step.msg.status) {
        (Some("INVITE"), None) => true,
        (Some("ACK"), None) => step.auto,
        (None, Some(status)) => {
            (200..300).contains(&status)
                && step.msg.cseq_method.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("INVITE"))
        }
        _ => false,
    }
}

fn capture_evidence(index: &Index<'_>, report: &mut Report) {
    match &index.pivot.case.source {
        None => report.error(
            "capture/source-missing",
            "case.source",
            "a captured document does not say what it was cut from",
            "state `source.capture`, `source.call_groups` and `source.anonymized`",
        ),
        Some(source) if !source.capture_sha256.iter().all(|hash| is_sha256(hash)) => report.error(
            "capture/hash-shape",
            "case.source.capture_sha256",
            "a capture's content hash is not a SHA-256 in lowercase hex",
            "state each file's SHA-256 as 64 lowercase hex digits",
        ),
        Some(_) => {}
    }
    if index.pivot.timing.capture_span_ms.is_none() {
        report.error(
            "capture/span-missing",
            "timing.capture_span_ms",
            "a captured document states no capture span",
            "state the case's span: the last step's `observed.at_us` in milliseconds",
        );
    }
    // A capture coordinate pairs a step with the message it is compared against,
    // and the pairing is a lookup — so two steps may name one message where the
    // SUT emits it twice, which is what a DERIVED provisional expectation does,
    // and where the far side of a relayed re-INVITE was transcribed onto the
    // other leg: that pair is one message on TWO legs in OPPOSITE ops, and
    // nothing else. Both halves gate, as they do for `optional`: the flag
    // alone would exempt every duplicate in the file, the shape alone a
    // silent inference.
    let flagged = |kind: &str| {
        index
            .pivot
            .case
            .annotations
            .as_ref()
            .is_some_and(|a| a.flags.iter().any(|f| f.kind == kind))
    };
    let derived = flagged(DERIVED_PROVISIONAL_FLAG);
    let far_side = flagged(FAR_SIDE_REINVITE_FLAG);
    let owed: BTreeSet<&str> = index
        .pivot
        .case
        .annotations
        .iter()
        .flat_map(|a| a.flags.iter())
        .filter(|f| f.kind == OWED_ACK_FLAG)
        .flat_map(|f| owed_ack_ids(&f.detail))
        .collect();
    let mut seen: BTreeMap<(usize, usize), &crate::flow::Step> = BTreeMap::new();
    for (_, step) in index.all_steps() {
        if let Some(observed) = &step.observed {
            let coordinate = (observed.leg, observed.msg);
            let mirrored = |holder: &crate::flow::Step| {
                far_side
                    && far_side_shape(step)
                    && far_side_shape(holder)
                    && holder.leg != step.leg
                    && holder.op != step.op
            };
            if let Some(holder) = seen.get(&coordinate) {
                if !(derived && provisional_expect_shape(step)) && !mirrored(holder) {
                    report.error(
                        "capture/observed-duplicated",
                        at("flow", &step.id),
                        "two captured steps name one captured message",
                        "give the step its own `observed`, or state the pass that derived it",
                    );
                }
            } else {
                seen.insert(coordinate, step);
            }
        }
        if step.observed.is_none() && !(owed.contains(step.id.as_str()) && owed_ack_shape(step)) {
            report.error(
                "capture/observed-missing",
                at("flow", &step.id),
                "a captured step carries no capture coordinate",
                "state `observed`: the post-run confrontation pairs a run step with its captured message through it",
            );
        }
    }
}

/// Whether `hash` is a SHA-256 as `case.source.capture_sha256` states one:
/// 64 lowercase hex digits.
fn is_sha256(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
