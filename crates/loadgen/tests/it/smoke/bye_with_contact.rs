//! A scenario whose BYE carries a Contact, and the case waiver that keeps it
//! OK under the load audit.

use super::*;

/// A scenario that legitimately deviates from RFC 3261 §15.1: its BYE carries a
/// Contact header (BYE terminates the dialog, target refresh is meaningless),
/// deterministically tripping the non-advisory `no-contact-on-bye` audit
/// rule on every sampled call.
struct ByeWithContact;

impl ActorScenario for ByeWithContact {
    fn id(&self) -> ScenarioId {
        "bye_with_contact"
    }
    fn build(&self, env: &CallEnv<'_>) -> Result<ActorCall, StepError> {
        let actors = vec![
            ActorSpec {
                role: "alice",
                agent: env.alice.clone(),
                disposition: Disposition::Caller,
                media: MediaState::offer(OFFER_SDP),
                goals: vec![
                    Goal::new(
                        Barrier::None,
                        GoalStep::Invite { callee: "bob", plan: Some(env.invite_plan(&["bob"])) },
                    ),
                    Goal::new(
                        Barrier::AllConfirmed(&["alice", "bob"]),
                        GoalStep::ByeWith {
                            headers: vec![(
                                "Contact".to_string(),
                                "<sip:alice@127.0.0.1>".to_string(),
                            )],
                        },
                    )
                    .after(env.talk_time),
                ],
                invite_targets: vec![("bob", env.bob.clone())],
                via: None,
                feed: CtxFeed {
                    ringing_gate: true,
                    on_answer_rx: Feed::new(Some("time_to_200"), None),
                    on_bye_ok: Feed::new(Some("time_to_bye_200"), Some("bye_200")),
                    ..CtxFeed::default()
                },

                cseq: None,
                delayed: vec![],
                answers: Default::default(),
                side_acts: Default::default(),
                claim: None,
            },
            ActorSpec {
                role: "bob",
                agent: env.bob.clone(),
                disposition: Disposition::RingThenAnswer { ring: env.ring_delay },
                media: MediaState::answer(ANSWER_SDP),
                goals: vec![],
                invite_targets: vec![],
                via: None,
                feed: CtxFeed {
                    on_ack_rx: Feed::new(None, Some("connected")),
                    ..CtxFeed::default()
                },

                cseq: None,
                delayed: vec![],
                answers: Default::default(),
                side_acts: Default::default(),
                claim: None,
            },
        ];
        let plan = vec![phase("established", |s: &StateInner| {
            s.leg_at_least("alice", LegPhase::Confirmed)
                && s.leg_at_least("bob", LegPhase::Confirmed)
        })];
        Ok(ActorCall {
            actors,
            plan,
            settle: SettleBarrier::default_ceiling(),
            expect: Expect::answered(),

            waivers: Vec::new(),
            automatics: Default::default(),
            ceiling: None,
            delta_policy: None,
            reception_observer: None,
        })
    }
}

/// (c) `allowViolations` waives a NAMED RFC audit rule per call. Baseline: the
/// deviating scenario (BYE + Contact) reclassifies every sampled call to
/// `rfc_audit_fail`. With a case carrying
/// `allowViolations: ["no-contact-on-bye"]` the SAME flow stays OK —
/// the load-surface analogue of `Harness::allow_violation`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: loadgen"]
async fn loadgen_allow_violations_waives_named_rfc_rule() {
    let (_h, b2bua, core, transport) = setup(6740, Correlation::header("X-Loadgen-Id"), 5).await;

    let baseline =
        Arc::new(Reporter::new(ReporterCfg { sample_cap: 5, background_record_every: 1 }));
    let driver = Driver::new(
        cfg(b2bua.addr, 40.0, 2, 16, 0xA0D17),
        vec![(Arc::new(ByeWithContact) as Arc<dyn ActorScenario>, 1.0)],
        baseline.clone(),
        transport.clone(),
    );
    run_throttled(&driver).await;
    assert!(
        baseline.count("bye_with_contact", &ResultClass::RfcAuditFail) > 5,
        "the deviation must trip the audit without a waiver:\n{}",
        baseline.render_prometheus()
    );
    assert_eq!(baseline.count("bye_with_contact", &ResultClass::Ok), 0);

    let case = check_case(
        r#"{ "id": "waived-bye", "compatibleShapes": ["basic_call"],
             "allowViolations": ["no-contact-on-bye"] }"#,
    );
    let case = Arc::new(LoadCase::new(case, &Default::default(), 0x30B).unwrap());
    let waived = Arc::new(Reporter::new(ReporterCfg { sample_cap: 5, background_record_every: 1 }));
    let driver = Driver::new(
        cfg(b2bua.addr, 40.0, 2, 16, 0xA0D18),
        vec![MixEntry::from((Arc::new(ByeWithContact) as Arc<dyn ActorScenario>, 1.0))
            .with_case(Some(case))],
        waived.clone(),
        transport,
    );
    run_throttled(&driver).await;
    let ok = waived.count("bye_with_contact", &ResultClass::Ok);
    assert!(ok > 5, "waived calls must stay OK:\n{}", waived.render_prometheus());
    assert_eq!(
        waived.count("bye_with_contact", &ResultClass::RfcAuditFail),
        0,
        "the named rule must be exempt:\n{}",
        waived.render_prometheus()
    );

    settle_until(|| core.registry_size() == 0).await;
    assert_eq!(core.registry_size(), 0, "mux registry leak (allow_violations)");
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
}
