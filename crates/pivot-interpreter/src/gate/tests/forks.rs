//! The fork gate: which early dialog a datagram rides, minted or observed
//! (`PCAP2TEST_PIVOT_V3.md` §6.1).

use super::*;

/// The forking gate: two rings of one leg differ only by the To-tag the UAS
/// minted, so a PRACK for fork 1 must not complete fork 2's step.
#[test]
fn an_expect_scoped_to_a_fork_takes_only_that_fork_s_message() {
    let mut step =
        step(MsgSpec { method: Some("PRACK".into()), ..MsgSpec::default() }, CheckMode::Record);
    step.early = Some("f1".into());
    let mut prack = inbound_request("PRACK");
    prack.to_tag = Some("B-early-f1".into());
    assert!(rides_early_dialog(&step, &prack, Some("B-early-f1")).matches());

    let mut other_fork = prack.clone();
    other_fork.to_tag = Some("B-early-f2".into());
    assert_eq!(
        rides_early_dialog(&step, &other_fork, Some("B-early-f1")),
        GateVerdict::Rejects(
            "gated on early dialog \"f1\" (To-tag \"B-early-f1\"); To-tag \"B-early-f2\" arrived"
                .into()
        )
    );
    // A message with no To-tag rides no early dialog at all.
    let mut untagged = prack.clone();
    untagged.to_tag = None;
    assert!(!rides_early_dialog(&step, &untagged, Some("B-early-f1")).matches());
}

/// A step naming no early dialog is scoped to none: the gate is silent, and
/// what the message carries in To is the discriminator's business, not its.
#[test]
fn a_step_naming_no_early_dialog_is_scoped_to_none() {
    let step =
        step(MsgSpec { method: Some("PRACK".into()), ..MsgSpec::default() }, CheckMode::Record);
    let mut prack = inbound_request("PRACK");
    prack.to_tag = Some("whatever".into());
    assert!(rides_early_dialog(&step, &prack, None).matches());
    assert!(rides_observed_fork(&step, &prack, &LearnedForks::default()).matches());
}

/// A step gated on an observed fork, with the fork it names bound or not.
fn observed_step(early: &str) -> CompiledStep {
    let mut step = step(
        MsgSpec { status: Some(180), cseq_method: Some("INVITE".into()), ..MsgSpec::default() },
        CheckMode::Record,
    );
    step.early = Some(early.into());
    step
}

/// The observed-fork demux: an unbound id takes a free tag, and a second id
/// cannot take a tag another id on the leg already rides — one tag toward
/// this side is ONE early dialog (RFC 3261 §12.1.1), whatever the document
/// hoped.
#[test]
fn a_second_observed_fork_refuses_a_tag_another_id_already_rides() {
    let mut ring = inbound_response(180, "INVITE");
    ring.to_tag = Some("sut-tag-1".into());

    let mut learned = LearnedForks::default();
    assert!(rides_observed_fork(&observed_step("f1"), &ring, &learned).matches());
    learned.bind("A", "f1", "sut-tag-1");
    assert_eq!(
        rides_observed_fork(&observed_step("f2"), &ring, &learned),
        GateVerdict::Rejects(
            "gated on early dialog \"f2\", which must be a dialog of its own; \
                 To-tag \"sut-tag-1\" already rides \"f1\""
                .into()
        )
    );
    // A fresh tag is a dialog of its own, and f2 is free to be it.
    let mut second = ring.clone();
    second.to_tag = Some("sut-tag-2".into());
    assert!(rides_observed_fork(&observed_step("f2"), &second, &learned).matches());
}

/// A bound id requires the tag that taught it, exactly as a minted fork
/// requires the tag it answered under.
#[test]
fn a_bound_observed_fork_refuses_every_other_tag() {
    let mut learned = LearnedForks::default();
    learned.bind("A", "f1", "sut-tag-1");
    let mut same = inbound_response(180, "INVITE");
    same.to_tag = Some("sut-tag-1".into());
    assert!(rides_observed_fork(&observed_step("f1"), &same, &learned).matches());

    let mut other = same.clone();
    other.to_tag = Some("sut-tag-2".into());
    assert_eq!(
        rides_observed_fork(&observed_step("f1"), &other, &learned),
        GateVerdict::Rejects(
            "gated on early dialog \"f1\" (To-tag \"sut-tag-1\"); To-tag \"sut-tag-2\" arrived"
                .into()
        )
    );
    // A message with no To-tag rides no early dialog at all, bound or not.
    let mut untagged = same.clone();
    untagged.to_tag = None;
    assert!(!rides_observed_fork(&observed_step("f1"), &untagged, &learned).matches());
    assert!(!rides_observed_fork(&observed_step("f9"), &untagged, &learned).matches());
}

/// A FINAL under a second tag is a second observed fork exactly as a
/// provisional is — nothing in the fork gate reads the status. This is the
/// forking shape where one fork rings and another answers: 180 under tag X,
/// 200 under tag Y, one INVITE transaction. Taking a final under another
/// fork's tag is the runner's reading, not the gate's (`exec::legs`).
#[test]
fn a_final_under_a_second_tag_is_a_second_observed_fork() {
    let mut learned = LearnedForks::default();
    learned.bind("A", "r1", "sut-tag-1");
    let mut answer = step(
        MsgSpec { status: Some(200), cseq_method: Some("INVITE".into()), ..MsgSpec::default() },
        CheckMode::Record,
    );
    answer.early = Some("r2".into());
    let mut ok = inbound_response(200, "INVITE");
    ok.to_tag = Some("sut-tag-2".into());
    assert!(rides_observed_fork(&answer, &ok, &learned).matches());
    ok.to_tag = Some("sut-tag-1".into());
    assert!(!rides_observed_fork(&answer, &ok, &learned).matches(), "r1's tag is not r2's");
}

/// A leg owns its own learned tag space: a binding on ANOTHER leg neither
/// satisfies this leg's id nor holds a tag against it.
#[test]
fn a_binding_on_another_leg_is_another_dialog() {
    let mut learned = LearnedForks::default();
    learned.bind("B", "f1", "sut-tag-1");
    let mut ring = inbound_response(180, "INVITE");
    ring.to_tag = Some("sut-tag-1".into());
    // The step under test rides leg "A", where nothing is bound.
    assert!(rides_observed_fork(&observed_step("f2"), &ring, &learned).matches());
    assert!(rides_observed_fork(&observed_step("f1"), &ring, &learned).matches());
}
