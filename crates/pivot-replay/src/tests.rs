use super::*;
use pivot_schema::call::{Abandoned, Attempt, Call, Callee, Refused};

fn call(refused: Option<Refused>, abandoned: Option<Abandoned>, dials: bool) -> Call {
    Call {
        id: "c1".into(),
        caller_leg: "A".into(),
        attempts: if dials {
            vec![Attempt {
                branch: 0,
                position: 0,
                leg: "B".into(),
                callee: Callee { identity: "called-0-0".into() },
                r#final: None,
                cause: None,
                joined_by: None,
                cause_evidence: Vec::new(),
                join_evidence: None,
                no_answer_ms: None,
            }]
        } else {
            Vec::new()
        },
        refused,
        abandoned,
        relay18x: None,
    }
}

fn refusal() -> Refused {
    Refused { step: "s3".into(), evidence: None }
}

fn abandon() -> Abandoned {
    Abandoned { step: "s3".into(), evidence: None }
}

fn addrs() -> BTreeMap<String, SocketAddr> {
    BTreeMap::from([("ep0".to_string(), "127.0.0.1:5060".parse().unwrap())])
}

#[test]
fn a_document_that_dials_states_no_reason_not_to() {
    assert_eq!(NoDial::of(&[call(None, None, true)]), None);
    assert_eq!(NoDial::of(&[call(Some(refusal()), None, false)]), Some(NoDial::Refused));
    assert_eq!(NoDial::of(&[call(None, Some(abandon()), false)]), Some(NoDial::Abandoned));
}

/// The system still dials an abandoned case, so its egress must land on a
/// socket nothing binds, never on the caller's, which the document plays.
#[test]
fn an_abandoned_case_egresses_where_nothing_binds() {
    let target = egress_target(&addrs(), "ep1", Some(NoDial::Abandoned)).unwrap();
    assert_eq!(target, "127.0.0.1:9".parse::<SocketAddr>().unwrap());
    let named = egress_target(&addrs(), "ep0", Some(NoDial::Abandoned)).unwrap();
    assert_eq!(named, "127.0.0.1:9".parse::<SocketAddr>().unwrap());
}

#[test]
fn a_refused_case_still_stands_its_own_first_endpoint_in() {
    let target = egress_target(&addrs(), "ep1", Some(NoDial::Refused)).unwrap();
    assert_eq!(target, "127.0.0.1:5060".parse::<SocketAddr>().unwrap());
}

#[test]
fn a_case_that_dials_takes_the_endpoint_it_names_and_refuses_any_other() {
    assert_eq!(
        egress_target(&addrs(), "ep0", None).unwrap(),
        "127.0.0.1:5060".parse::<SocketAddr>().unwrap()
    );
    assert!(egress_target(&addrs(), "ep1", None).is_err());
}

/// A run's summary line states how its cleanup stands: clean where it was
/// checked, not checked with the lane's reason, DIRTY with what was held; a
/// run whose cleanup was not checked still passes.
#[test]
fn a_summary_line_states_a_cleanup_not_checked_with_its_reason() {
    let summary = |cleanup| RunSummary {
        verdict: pivot_schema::bundle::VerdictStatus::Ok,
        failures: 0,
        cleanup,
        rfc: RunRfcAudit::NotAudited { reason: "none".into() },
        bundle: PathBuf::from("/b"),
        outages: Vec::new(),
    };
    let sut = |cleanup| {
        let line = summary_line("c", &summary(cleanup));
        line.split(", ").nth(1).expect("a sut field").to_string()
    };
    assert_eq!(sut(Ok(Cleaned::Checked)), "sut clean");
    assert_eq!(
        sut(Ok(Cleaned::NotChecked("no call state".into()))),
        "sut not checked (no call state)"
    );
    assert_eq!(sut(Err("1 call held".into())), "sut DIRTY (1 call held)");
    assert!(summary(Ok(Cleaned::NotChecked("no call state".into()))).passed());
}
