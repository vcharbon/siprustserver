use super::*;
use crate::IdentityBindings;
use pivot_schema::bundle::ClockMode;
use pivot_schema::scoping::CheckClass;
use sip_message::SipParser;

/// A two-leg document whose callee leg claims by the `by` given, stating
/// the origin lane its content came from where it names one.
fn plan_of(claim: &str, origin_lane: Option<&str>) -> Plan {
    let origin_lane =
        origin_lane.map(|lane| format!(r#", "origin_lane": "{lane}""#)).unwrap_or_default();
    let text = format!(
        r#"{{
              "pivot_version": 3,
              "case": {{ "id": "t", "title": "t", "family": "transparent", "variant": "repro",
                        "origin": "authored", "lanes": {{ "upstream-fake": "ok" }}{origin_lane} }},
              "identities": [
                {{ "name": "caller", "kind": "external-caller", "forms": ["private"] }},
                {{ "name": "called-0-0", "kind": "site", "forms": ["e164"] }} ],
              "calls": [ {{ "id": "c1", "caller_leg": "A", "attempts": [
                 {{ "branch": 0, "position": 0, "leg": "B", "callee": {{ "identity": "called-0-0" }} }} ] }} ],
              "endpoints": [ {{ "id": "ep0", "observed": "127.0.0.1:5060", "side": "peer", "binding": "dedicated" }} ],
              "actors": [ {{ "id": "uac1", "kind": "uac", "endpoint": "ep0" }},
                          {{ "id": "uas1", "kind": "uas", "endpoint": "ep0", "claim": {{ "by": "{claim}" }} }} ],
              "legs": [ {{ "id": "A", "actor": "uac1", "dir": "out" }},
                        {{ "id": "B", "actor": "uas1", "dir": "in" }} ],
              "flow": [ {{ "id": "s1", "leg": "A", "op": "send", "msg": {{ "method": "INVITE" }},
                          "delay": {{ "ms": 0, "from": "trigger", "compressible": true, "timer_linked": false }} }} ],
              "postconditions": {{ "cdr": {{ "absent": "unit test" }} }},
              "timing": {{ "expect_budget_ms": 1000, "settle_budget_ms": 1000 }}
            }}"#
    );
    Plan::compile(pivot_schema::PivotV3::from_json(&text).expect("the fixture parses"))
        .expect("the fixture compiles")
}

fn plan(claim: &str) -> Plan {
    plan_of(claim, None)
}

fn config(bindings: IdentityBindings) -> RunConfig {
    RunConfig::new("upstream-demo", ClockMode::Virtual, "127.0.0.1:5080").with_identities(bindings)
}

fn mismatch() -> Failure {
    Failure::CdrMismatch {
        expected: "some record where events matches Bye".into(),
        observed: "1 record(s): {events=\"bye\"}".into(),
    }
}

/// Compile once, run MANY: two instances of one plan must not share the
/// identity nonce their dialogs are minted from.
#[test]
fn two_instances_of_one_plan_mint_disjoint_nonces() {
    let plan = plan("arrival-order");
    let bound = || config(IdentityBindings::new().bind("called-0-0", "e164", "0900004"));
    let first = Instance::new(&plan, bound());
    let second = Instance::new(&plan, bound());
    assert_ne!(first.nonce(), second.nonce());
    assert!(!first.nonce().is_empty());
}

/// A lane that seeds the nonce knows the ids its dials carry before the
/// run starts.
#[test]
fn an_instance_takes_the_nonce_its_lane_seeds() {
    let plan = plan("arrival-order");
    let bound = config(IdentityBindings::new().bind("called-0-0", "e164", "0900004"));
    let instance = Instance::new(&plan, bound.with_identity_nonce("lane-seed-1"));
    assert_eq!(instance.nonce(), "lane-seed-1");
}

#[test]
fn a_ruri_pos_claim_the_lane_left_unbound_refuses_before_the_run_dials() {
    let plan = plan("ruri-pos");
    // The lane bound nothing: the claim's number set would be empty, so the
    // run would dial and then report an unclaimed arrival.
    let instance = Instance::new(&plan, config(IdentityBindings::new()));
    assert!(!instance.verdict().passed());
    let failure = &instance.verdict().failures[0];
    assert!(
        matches!(failure, Failure::IdentityUnbound { identity, detail, .. }
            if identity == "called-0-0" && detail.contains("e164")),
        "{failure:?}"
    );

    // Bound in the form the identity declares: nothing to refuse.
    let bound =
        Instance::new(&plan, config(IdentityBindings::new().bind("called-0-0", "e164", "0900004")));
    assert!(bound.verdict().passed(), "{:?}", bound.verdict().failures);
}

/// A document in which alice, on `ep0`, calls `callees` parties in turn on
/// the one endpoint `ep1`, each claimed by R-URI position, as a neutral cut
/// states a numeric party: every callee identity declares `forms` (none
/// where it is empty).
fn plan_of_callees(callees: usize, forms: &[&str]) -> Plan {
    let forms = if forms.is_empty() {
        String::new()
    } else {
        let quoted: Vec<String> = forms.iter().map(|form| format!("{form:?}")).collect();
        format!(r#", "forms": [{}]"#, quoted.join(", "))
    };
    plan_with_callees(callees, "ruri-pos", |s| {
        format!(r#""kind": "unknown", "observed": "1555010{s}"{forms}"#)
    })
}

/// [`plan_of_callees`] with the `s`th callee identity's fields beside its
/// name written by `identity`, each callee claiming by `claim`.
fn plan_with_callees(callees: usize, claim: &str, identity: impl Fn(usize) -> String) -> Plan {
    plan_with_callees_on(callees, claim, identity, |_| 1)
}

/// [`plan_with_callees`] with the `s`th callee on the endpoint
/// `ep{endpoint(s)}`, each endpoint at an address of its own.
fn plan_with_callees_on(
    callees: usize,
    claim: &str,
    identity: impl Fn(usize) -> String,
    endpoint: impl Fn(usize) -> usize,
) -> Plan {
    let range = 0..callees;
    let used: BTreeSet<usize> = range.clone().map(&endpoint).collect();
    let endpoints: Vec<String> = used
        .iter()
        .map(|n| {
            format!(r#"{{ "id": "ep{n}", "observed": "192.0.2.{}:5060", "side": "peer", "binding": "dedicated" }}"#, 19 + n)
        })
        .collect();
    let identities: Vec<String> = range
        .clone()
        .map(|s| format!(r#"{{ "name": "called-0-{s}", {} }}"#, identity(s)))
        .collect();
    let attempts: Vec<String> = range
        .clone()
        .map(|s| {
            format!(r#"{{ "branch": 0, "position": {s}, "leg": "B{s}", "callee": {{ "identity": "called-0-{s}" }} }}"#)
        })
        .collect();
    let actors: Vec<String> = range
        .clone()
        .map(|s| {
            format!(
                r#"{{ "id": "uas{s}", "kind": "uas", "endpoint": "ep{}", "claim": {{ "by": "{claim}" }} }}"#,
                endpoint(s)
            )
        })
        .collect();
    let legs: Vec<String> =
        range.map(|s| format!(r#"{{ "id": "B{s}", "actor": "uas{s}", "dir": "in" }}"#)).collect();
    let text = format!(
        r#"{{
              "pivot_version": 3,
              "case": {{ "id": "t", "title": "t", "family": "transparent", "variant": "repro",
                        "origin": "authored", "lanes": {{ "upstream-fake": "ok" }} }},
              "identities": [
                {{ "name": "caller", "kind": "unknown", "observed": "alice" }}, {identities} ],
              "calls": [ {{ "id": "c1", "caller_leg": "A", "attempts": [ {attempts} ] }} ],
              "endpoints": [
                {{ "id": "ep0", "observed": "192.0.2.10:5060", "side": "peer", "binding": "dedicated" }}, {endpoints} ],
              "actors": [ {{ "id": "uac1", "kind": "uac", "endpoint": "ep0" }}, {actors} ],
              "legs": [ {{ "id": "A", "actor": "uac1", "dir": "out" }}, {legs} ],
              "flow": [ {{ "id": "s1", "leg": "A", "op": "send", "msg": {{ "method": "INVITE" }},
                          "delay": {{ "ms": 0, "from": "trigger", "compressible": true, "timer_linked": false }} }} ],
              "postconditions": {{ "cdr": {{ "absent": "unit test" }} }},
              "timing": {{ "expect_budget_ms": 1000, "settle_budget_ms": 1000 }}
            }}"#,
        identities = identities.join(", "),
        endpoints = endpoints.join(", "),
        attempts = attempts.join(", "),
        actors = actors.join(", "),
        legs = legs.join(", "),
    );
    Plan::compile(pivot_schema::PivotV3::from_json(&text).expect("the fixture parses"))
        .expect("the fixture compiles")
}

/// The system's INVITE to the called side, its Request-URI user `user`.
fn invite_to(user: &str) -> Inbound {
    let raw = format!(
        "INVITE sip:{user}@192.0.2.20:5060 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-1\r\n\
         Max-Forwards: 69\r\n\
         From: <sip:alice@192.0.2.1>;tag=a1\r\n\
         To: <sip:{user}@192.0.2.20>\r\n\
         Call-ID: c-1@192.0.2.1\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:192.0.2.1:5060>\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let parsed = sip_message::CustomParser::new().parse(raw.as_bytes()).expect("the INVITE parses");
    Inbound::of(&parsed)
}

#[test]
fn a_position_claim_on_a_lane_binding_nothing_takes_the_only_callee_s_call_and_states_it() {
    let plan = plan_of_callees(1, &[]);
    let mut instance = Instance::new(&plan, config(IdentityBindings::new()));
    assert!(instance.verdict().passed(), "{:?}", instance.verdict().failures);
    assert_eq!(instance.claim("ep1", "15550100", &invite_to("15550100")).unwrap(), "B0");
    assert!(
        matches!(
            instance.claim("ep1", "15550100", &invite_to("15550100")),
            Err(ClaimError::AllClaimed { .. })
        ),
        "the one leg claims once"
    );
    assert!(instance.verdict().passed(), "{:?}", instance.verdict().failures);
    assert_eq!(
        instance.verdict().arrival_claims,
        vec![ArrivalClaim {
            leg: "B0".into(),
            identity: "called-0-0".into(),
            captured: "15550100".into(),
            dialled: "15550100".into(),
        }],
        "the claim by arrival is stated, and agrees"
    );
}

#[test]
fn the_capture_s_user_and_the_dialled_one_compare_under_one_reading() {
    let plan = plan_with_callees(1, "ruri-pos", |_| {
        r#""kind": "unknown", "observed": "+1-555-0100""#.into()
    });
    let mut instance = Instance::new(&plan, config(IdentityBindings::new()));
    assert_eq!(instance.claim("ep1", "+15550100", &invite_to("+15550100")).unwrap(), "B0");
    assert!(instance.verdict().passed(), "{:?}", instance.verdict().failures);
    assert_eq!(instance.verdict().arrival_claims[0].captured, "+15550100");
}

#[test]
fn a_position_claim_whose_identity_declares_a_form_or_holds_no_wire_user_still_refuses() {
    for identity in [
        r#""kind": "unknown""#,
        r#""kind": "unknown", "observed": """#,
        r#""kind": "site", "observed": "+15550100""#,
        r#""kind": "unknown", "observed": "15550100", "forms": ["e164"]"#,
    ] {
        let plan = plan_with_callees(1, "ruri-pos", |_| identity.into());
        let instance = Instance::new(&plan, config(IdentityBindings::new()));
        assert!(
            matches!(instance.verdict().failures.as_slice(),
                [Failure::IdentityUnbound { identity, .. }] if identity == "called-0-0"),
            "{identity}: {:?}",
            instance.verdict().failures
        );
    }
}

/// A claim the document declares by arrival order tells legs apart by no
/// user, so nothing checks the one its INVITE was dialled at.
#[test]
fn a_declared_arrival_order_claim_is_checked_against_no_user() {
    let plan = plan_with_callees(1, "arrival-order", |_| {
        r#""kind": "unknown", "observed": "15550100""#.into()
    });
    let mut instance = Instance::new(&plan, config(IdentityBindings::new()));
    assert_eq!(instance.claim("ep1", "15559999", &invite_to("15559999")).unwrap(), "B0");
    assert!(instance.verdict().passed(), "{:?}", instance.verdict().failures);
    assert!(
        instance.verdict().arrival_claims.is_empty(),
        "{:?}",
        instance.verdict().arrival_claims
    );
}

#[test]
fn a_position_claim_no_lane_can_bind_beside_another_callee_still_refuses() {
    let plan = plan_of_callees(2, &[]);
    let instance = Instance::new(&plan, config(IdentityBindings::new()));
    let unbound: Vec<&Failure> = instance
        .verdict()
        .failures
        .iter()
        .filter(|failure| matches!(failure, Failure::IdentityUnbound { .. }))
        .collect();
    assert_eq!(unbound.len(), 2, "{:?}", instance.verdict().failures);
    assert!(
        matches!(unbound[0], Failure::IdentityUnbound { identity, detail, .. }
            if identity == "called-0-0" && detail.contains("declares no dial form")),
        "{:?}",
        unbound[0]
    );
}

/// Alice calls two parties in turn, each on an endpoint of its own, each
/// identity of kind `unknown` holding the user its capture observed.
fn plan_of_callees_on_their_own_endpoints() -> Plan {
    plan_with_callees_on(
        2,
        "ruri-pos",
        |s| format!(r#""kind": "unknown", "observed": "1555010{s}""#),
        |s| 1 + s,
    )
}

#[test]
fn a_position_claim_on_each_callee_s_own_endpoint_takes_the_call_arriving_there_by_arrival() {
    let plan = plan_of_callees_on_their_own_endpoints();
    let mut instance = Instance::new(&plan, config(IdentityBindings::new()));
    assert!(instance.verdict().passed(), "{:?}", instance.verdict().failures);
    assert_eq!(
        instance.claim("ep2", "15550101", &invite_to("15550101")).unwrap(),
        "B1",
        "an INVITE reaching the second endpoint first is still the second endpoint's leg"
    );
    assert_eq!(instance.claim("ep1", "15550100", &invite_to("15550100")).unwrap(), "B0");
    assert!(instance.verdict().passed(), "{:?}", instance.verdict().failures);
    assert_eq!(
        instance.verdict().arrival_claims,
        vec![
            ArrivalClaim {
                leg: "B1".into(),
                identity: "called-0-1".into(),
                captured: "15550101".into(),
                dialled: "15550101".into(),
            },
            ArrivalClaim {
                leg: "B0".into(),
                identity: "called-0-0".into(),
                captured: "15550100".into(),
                dialled: "15550100".into(),
            },
        ]
    );
}

#[test]
fn a_callee_on_its_own_endpoint_dialled_at_another_user_fails_that_leg_alone() {
    let plan = plan_of_callees_on_their_own_endpoints();
    let mut instance = Instance::new(&plan, config(IdentityBindings::new()));
    assert_eq!(instance.claim("ep1", "15550100", &invite_to("15550100")).unwrap(), "B0");
    assert_eq!(instance.claim("ep2", "15559999", &invite_to("15559999")).unwrap(), "B1");
    assert_eq!(
        instance.verdict().failures,
        vec![Failure::DialledUserDiffers {
            leg: "B1".into(),
            identity: "called-0-1".into(),
            captured: "15550101".into(),
            dialled: "15559999".into(),
        }]
    );
}

#[test]
fn position_claims_refuse_where_their_legs_share_an_endpoint_and_not_on_an_endpoint_of_one_leg() {
    let plan = plan_with_callees_on(
        3,
        "ruri-pos",
        |s| format!(r#""kind": "unknown", "observed": "1555010{s}""#),
        |s| if s < 2 { 1 } else { 2 },
    );
    let instance = Instance::new(&plan, config(IdentityBindings::new()));
    let unbound: Vec<&str> = instance
        .verdict()
        .failures
        .iter()
        .filter_map(|failure| match failure {
            Failure::IdentityUnbound { identity, .. } => Some(identity.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(unbound, ["called-0-0", "called-0-1"], "{:?}", instance.verdict().failures);
}

#[test]
fn a_position_claim_on_the_only_callee_with_a_number_bound_matches_that_number_alone() {
    let plan = plan_of_callees(1, &[]);
    let lane = config(IdentityBindings::new()).with_claim_number("called-0-0", "15550100");
    let mut instance = Instance::new(&plan, lane);
    assert!(instance.verdict().passed(), "{:?}", instance.verdict().failures);
    assert!(
        matches!(
            instance.claim("ep1", "15559999", &invite_to("15559999")),
            Err(ClaimError::NoMatch { .. })
        ),
        "a claim the lane binds keeps its discriminator"
    );
    assert_eq!(instance.claim("ep1", "15550100", &invite_to("15550100")).unwrap(), "B0");
}

#[test]
fn a_leg_claimed_by_arrival_that_the_system_dials_at_another_user_fails_naming_both_users() {
    let plan = plan_of_callees(1, &[]);
    let mut instance = Instance::new(&plan, config(IdentityBindings::new()));
    assert_eq!(
        instance.claim("ep1", "15559999", &invite_to("15559999")).unwrap(),
        "B0",
        "the leg still takes the call, so the run completes it"
    );
    assert!(!instance.verdict().passed(), "a wrong dialled user passed the run");
    let named: Vec<String> = instance
        .verdict()
        .failures
        .iter()
        .map(ToString::to_string)
        .filter(|text| text.contains("15559999") && text.contains("15550100"))
        .collect();
    assert_eq!(named.len(), 1, "{:?}", instance.verdict().failures);
    assert_eq!(
        instance.verdict().failures,
        vec![Failure::DialledUserDiffers {
            leg: "B0".into(),
            identity: "called-0-0".into(),
            captured: "15550100".into(),
            dialled: "15559999".into(),
        }]
    );
    assert!(
        matches!(instance.verdict().arrival_claims.as_slice(), [note] if !note.agrees()),
        "{:?}",
        instance.verdict().arrival_claims
    );
}

#[test]
fn a_position_claim_with_no_dial_form_on_a_lane_binding_other_numbers_still_refuses() {
    let plan = plan_of_callees(1, &[]);
    let caller_bound = config(IdentityBindings::new().bind("caller", "private", "15550001"));
    let claim_bound = config(IdentityBindings::new()).with_claim_number("caller", "15550001");
    for lane in [caller_bound, claim_bound] {
        let instance = Instance::new(&plan, lane);
        assert!(
            instance.verdict().failures.iter().any(|failure| matches!(
                failure,
                Failure::IdentityUnbound { identity, .. } if identity == "called-0-0"
            )),
            "{:?}",
            instance.verdict().failures
        );
    }
}

#[test]
fn a_per_call_directive_that_reaches_no_dial_refuses_before_the_run_dials() {
    let plan = plan("arrival-order");
    let bound = || config(IdentityBindings::new().bind("called-0-0", "e164", "0900004"));

    // The document's own call: the directive lands on its opening INVITE.
    let placed = Instance::new(&plan, bound().with_call_header("c1", "X-Api-Call", "{}"));
    assert!(placed.verdict().passed(), "{:#?}", placed.verdict().failures);
    assert_eq!(plan.dial_of_call("c1"), Some("s1"));
    assert_eq!(plan.call_dialled_by("s1"), Some("c1"));

    // A call id nothing declares would stamp its header on nothing at all.
    let stray = Instance::new(&plan, bound().with_call_header("c9", "X-Api-Call", "{}"));
    let failure = &stray.verdict().failures[0];
    assert!(
        matches!(failure, Failure::CallDirectiveUnplaced { call, detail }
            if call == "c9" && detail.contains("no calls[] entry")),
        "{failure:?}"
    );
}

#[test]
fn a_classified_finding_from_another_lane_is_recorded_and_does_not_fail_the_run() {
    let plan = plan_of("arrival-order", Some("origin-platform"));
    let mut instance = Instance::new(&plan, config(IdentityBindings::new()));
    assert!(
        !instance.record(Finding::new(Some(CheckClass::CdrVocabulary), mismatch())),
        "a foreign lane's vocabulary does not gate"
    );
    assert!(instance.verdict().passed(), "{:#?}", instance.verdict().failures);
    assert_eq!(instance.verdict().informative.len(), 1);
    assert_eq!(instance.verdict().informative[0].class, CheckClass::CdrVocabulary);
    assert_eq!(instance.verdict().informative[0].finding, mismatch(), "evaluated, not skipped");

    // An unclassified finding is the protocol's own and gates everywhere.
    assert!(instance.record(Finding::gating(mismatch())));
    assert!(!instance.verdict().passed());
    assert_eq!(instance.verdict().failures.len(), 1);
}

#[test]
fn a_classified_finding_gates_on_its_own_lane_and_wherever_the_lane_states_so() {
    // Replayed at home, the origin platform's vocabulary is the system's own.
    let home = plan_of("arrival-order", Some("upstream-demo"));
    let mut instance = Instance::new(&home, config(IdentityBindings::new()));
    assert!(instance.record(Finding::new(Some(CheckClass::CdrVocabulary), mismatch())));
    assert!(!instance.verdict().passed());
    assert!(instance.verdict().informative.is_empty());

    // A foreign lane that shares the vocabulary states `gating` outright.
    let foreign = plan_of("arrival-order", Some("origin-platform"));
    let shared = config(IdentityBindings::new())
        .with_check_scoping(CheckClass::CdrVocabulary, CheckDisposition::Gating);
    let mut instance = Instance::new(&foreign, shared);
    assert!(instance.record(Finding::new(Some(CheckClass::CdrVocabulary), mismatch())));
    assert!(!instance.verdict().passed());

    // And the other direction: a lane replaying its OWN document under a
    // foreign header profile states `informative`.
    let borrowed = config(IdentityBindings::new())
        .with_check_scoping(CheckClass::OriginPlatformHeader, CheckDisposition::Informative);
    let mut instance = Instance::new(&home, borrowed);
    assert!(!instance.record(Finding::new(Some(CheckClass::OriginPlatformHeader), mismatch())));
    assert!(instance.verdict().passed(), "{:#?}", instance.verdict().failures);
    assert_eq!(instance.verdict().informative.len(), 1);
}

#[test]
fn a_document_naming_no_origin_lane_downgrades_nothing() {
    let plan = plan("arrival-order");
    let mut instance = Instance::new(&plan, config(IdentityBindings::new()));
    assert!(instance.record(Finding::new(Some(CheckClass::CdrVocabulary), mismatch())));
    assert!(!instance.verdict().passed());
    assert!(instance.verdict().informative.is_empty());
}

#[test]
fn a_claim_that_needs_no_number_is_not_refused_for_want_of_one() {
    // `arrival-order` tells INVITEs apart by nothing, so an unbound identity
    // costs it nothing and must not fail the run.
    let plan = plan("arrival-order");
    let instance = Instance::new(&plan, config(IdentityBindings::new()));
    assert!(instance.verdict().passed(), "{:?}", instance.verdict().failures);
}
