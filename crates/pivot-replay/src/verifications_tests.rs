use std::path::PathBuf;

use pivot_schema::bundle::{Failure as Finding, RunVerdict};

use super::*;

const DRAIN: &str = "drain";
const DRAIN_SITE: &str = "post-run drain";
const RECORDS: &str = "records";
const RECORDS_REFERENCE: &str = "records-reference";

fn drained(failure: &Finding) -> bool {
    matches!(failure, Finding::CheckFailed { site, .. } if site == DRAIN_SITE)
}

fn records(failure: &Finding) -> bool {
    matches!(failure, Finding::CdrMismatch { .. })
}

/// A product's table: a drain gate charged at its site, a records gate with
/// its reference companion.
const TABLE: Gates = Gates {
    gates: &[
        Gate { name: DRAIN, source: "lane gate", charges: drained },
        Gate { name: RECORDS, source: "records-judge", charges: records },
    ],
    reference: Some(Reference { name: RECORDS_REFERENCE, gate: RECORDS }),
};

fn cell(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pivot-lines-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn written(dir: &Path) -> Vec<Line> {
    let lines = serde_json::from_str(&std::fs::read_to_string(dir.join(FILE)).unwrap()).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    lines
}

fn answers(lines: &[Line]) -> Vec<String> {
    lines.iter().map(|line| format!("{} {} {:?}", line.name, line.source, line.answer)).collect()
}

fn drain_breach() -> Finding {
    Finding::CheckFailed {
        site: DRAIN_SITE.into(),
        field: "sut.drained".into(),
        op: "drained".into(),
        expected: "no hold left".into(),
        observed: "1 hold left".into(),
    }
}

/// A failure charged at a registered gate's site fails that gate's line,
/// typed to the system under test, and leaves the call line passing.
#[test]
fn a_failure_at_a_registered_site_fails_its_gate_and_not_the_call() {
    let dir = cell("site");
    crate::verdict::write(&dir, &RunVerdict::ok("case", "lane"), &TABLE).unwrap();
    declare(&dir, &RunVerdict::ok("case", "lane"), &[(DRAIN, Standing::Pending)], &TABLE).unwrap();
    crate::verdict::charge(&dir, drain_breach(), &TABLE).unwrap();
    let lines = written(&dir);
    assert_eq!(answers(&lines), ["call interpreter Pass", "drain lane gate Fail"]);
    assert_eq!(lines[1].detail.as_ref().and_then(|d| d.side.as_deref()), Some("sut"));
}

/// With no gate registered, the same failure is the call's own.
#[test]
fn with_no_gate_registered_every_failure_is_the_calls() {
    let mut verdict = RunVerdict::ok("case", "lane");
    verdict.fail(drain_breach());
    let lines = lines_of(&verdict, &BTreeMap::new(), &Gates::NONE);
    assert_eq!(answers(&lines), ["call interpreter Fail"]);
    assert_eq!(lines[0].detail.as_ref().and_then(|d| d.side.as_deref()), None);
}

/// A gate the lane does not check is `not-checked` for its reason, a failure
/// charged to it failing neither the verdict nor a line; its reference states
/// no line, and the batch's end does not settle it.
#[test]
fn a_gate_not_checked_keeps_its_reason_and_the_verdict_through_a_charge_and_the_end() {
    let dir = cell("not-checked");
    crate::verdict::write(&dir, &RunVerdict::ok("case", "lane"), &TABLE).unwrap();
    let standing = [
        (DRAIN, Standing::Judged),
        (RECORDS, Standing::NotChecked("no record source on this lane".into())),
        (RECORDS_REFERENCE, Standing::Unchecked("no reference stated".into())),
    ];
    declare(&dir, &RunVerdict::ok("case", "lane"), &standing, &TABLE).unwrap();
    let mismatch = Finding::CdrMismatch { expected: "1 record".into(), observed: "none".into() };
    let charged = crate::verdict::charge(&dir, mismatch, &TABLE).unwrap();
    settle(&dir, &[(RECORDS, Standing::Judged)], &TABLE).unwrap();
    let stored = crate::verdict::read(&dir).unwrap();
    assert_eq!((charged.status, stored.status), (VerdictStatus::Ok, VerdictStatus::Ok));
    assert_eq!(stored.failures, []);
    let lines = written(&dir);
    assert_eq!(
        answers(&lines),
        ["call interpreter Pass", "drain lane gate Pass", "records records-judge NotChecked"]
    );
    assert_eq!(lines[2].message.as_deref(), Some("no record source on this lane"));
    assert_eq!(lines[2].detail, None);
}

/// A gate unanswered as its cell lands says in the file where its answer will be.
#[test]
fn a_pending_gate_names_the_result_store_its_answer_goes_to() {
    let dir = cell("pending");
    let verdict = RunVerdict::ok("case", "lane");
    declare(&dir, &verdict, &[(RECORDS, Standing::Pending)], &TABLE).unwrap();
    let lines = written(&dir);
    assert_eq!(answers(&lines)[1], "records records-judge Pending");
    let said = lines[1].message.clone().unwrap_or_default();
    assert!(said.contains("is in the result store"), "{said}");
}

/// A reference left uncompared qualifies its gate's pass and stands beside
/// it, informative, under the gate's source; the batch's end settles a
/// pending gate and leaves an answered one as it is.
#[test]
fn a_reference_qualifies_its_gate_and_the_end_settles_only_a_pending_one() {
    let dir = cell("reference");
    crate::verdict::write(&dir, &RunVerdict::ok("case", "lane"), &TABLE).unwrap();
    let standing = [
        (DRAIN, Standing::Judged),
        (RECORDS, Standing::Pending),
        (RECORDS_REFERENCE, Standing::Unchecked("no reference stated".into())),
    ];
    declare(&dir, &RunVerdict::ok("case", "lane"), &standing, &TABLE).unwrap();
    let settled = [(DRAIN, Standing::Unchecked("late".into())), (RECORDS, Standing::Judged)];
    settle(&dir, &settled, &TABLE).unwrap();
    let lines = written(&dir);
    assert_eq!(
        answers(&lines),
        [
            "call interpreter Pass",
            "drain lane gate Pass",
            "records records-judge Pass",
            "records-reference records-judge NotCheckable",
        ]
    );
    assert!(lines[3].informative);
    assert_eq!(
        lines[2].message.as_deref(),
        Some("the reference was not compared: no reference stated")
    );
}

/// A gate the lane answers saying what it found passes with that message,
/// kept through the file's rewrite; a failure charged to it fails it with the
/// failure's own.
#[test]
fn a_gate_said_passes_with_what_the_lane_found_until_a_failure_is_charged() {
    let dir = cell("said");
    crate::verdict::write(&dir, &RunVerdict::ok("case", "lane"), &TABLE).unwrap();
    let said = "2 datagram(s) over, within the margin";
    declare(&dir, &RunVerdict::ok("case", "lane"), &[(DRAIN, Standing::Said(said.into()))], &TABLE)
        .unwrap();
    crate::verdict::write(&dir, &RunVerdict::ok("case", "lane"), &TABLE).unwrap();
    let kept = lines_of(&RunVerdict::ok("case", "lane"), &standings_in(&dir, &TABLE), &TABLE);
    assert_eq!(answers(&kept), ["call interpreter Pass", "drain lane gate Pass"]);
    assert_eq!(kept[1].message.as_deref(), Some(said));
    crate::verdict::charge(&dir, drain_breach(), &TABLE).unwrap();
    let lines = written(&dir);
    assert_eq!(answers(&lines), ["call interpreter Pass", "drain lane gate Fail"]);
    assert_ne!(lines[1].message.as_deref(), Some(said));
}

fn arrival(dialled: &str) -> ArrivalClaim {
    ArrivalClaim {
        leg: "B".into(),
        identity: "called-0-0".into(),
        captured: "15550100".into(),
        dialled: dialled.into(),
    }
}

/// A leg claimed by arrival at the user the capture shows stands as an
/// informative pass naming it; the cell's status does not turn on it.
#[test]
fn a_claim_by_arrival_that_agrees_is_an_informative_pass() {
    let mut verdict = RunVerdict::ok("case", "lane");
    verdict.arrival_claims.push(arrival("15550100"));
    let lines = lines_of(&verdict, &BTreeMap::new(), &Gates::NONE);
    assert_eq!(answers(&lines), ["call interpreter Pass", "claim interpreter Pass"]);
    assert!(lines[1].informative);
    assert!(lines[1].message.as_deref().is_some_and(|m| m.contains("\"15550100\"")));
}

/// One that differs fails its own line, naming both users and the verdict
/// failure that states it, beside the call line that failure fails.
#[test]
fn a_claim_by_arrival_that_differs_fails_naming_both_users() {
    let mut verdict = RunVerdict::ok("case", "lane");
    let claim = arrival("15559999");
    verdict.fail(Finding::DialledUserDiffers {
        leg: claim.leg.clone(),
        identity: claim.identity.clone(),
        captured: claim.captured.clone(),
        dialled: claim.dialled.clone(),
    });
    verdict.arrival_claims.push(claim);
    let lines = lines_of(&verdict, &BTreeMap::new(), &Gates::NONE);
    assert_eq!(answers(&lines), ["call interpreter Fail", "claim interpreter Fail"]);
    let line = &lines[1];
    assert!(!line.informative);
    let detail = line.detail.as_ref().expect("a failing claim line points at its evidence");
    assert_eq!(
        (detail.expected.as_deref(), detail.seen.as_deref(), detail.failures.as_slice()),
        (Some("15550100"), Some("15559999"), [0].as_slice())
    );
}
