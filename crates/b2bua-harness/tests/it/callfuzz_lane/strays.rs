//! Each stray method's waivers name its sender alone and waive only rules
//! the audit charges it, read on a basic call through the B2BUA.

use std::collections::HashSet;
use std::time::Duration;

use callshapes::shapes::{basic_call, default_binder};
use scenario_harness::actor::{
    run_built_actor_call, ActorScenario, Barrier, Goal, GoalStep, LateStray, LegPhase, Stray,
};
use scenario_harness::realcall::{CallCtx, CallEnv};
use scenario_harness::{Harness, StrayAim, StrayMethod};
use sip_message::generators::InDialogMethod;

/// The aims of a stray, during the call and past its end.
const AIMS: [StrayAim; 4] =
    [StrayAim::UnknownCall, StrayAim::UnknownDialog, StrayAim::EndedDialog, StrayAim::ReusedCallId];

/// The rules the audit charged the caller on a basic call through the B2BUA
/// in which she sends `stray` 45 s past her dialog's end, or twice once
/// confirmed, an INFO of hers between, its derived waivers registered: each
/// one names her.
async fn charged_by(stray: Stray) -> HashSet<String> {
    let name = format!("callfuzz-stray-{}", stray.label());
    let (scene, charlie) =
        super::super::call_shape_cells::refer_scene_on(Harness::new(&name)).await;
    let env = CallEnv::for_functional(
        &scene.alice,
        &scene.bob,
        Some(&charlie),
        scene.b2bua.addr,
        "X-Loadgen-Id",
        &name,
    );
    let mut call = basic_call(default_binder()).build(&env).expect("the basic call builds");
    let caller = call.actors.iter_mut().find(|a| a.role == "alice").expect("the caller");
    if stray.aim.after_the_end() {
        caller.side_acts.after_end = Some(LateStray { stray, after: Duration::from_secs(45) });
    } else {
        let at = caller.goals.iter().position(|g| matches!(g.step, GoalStep::Bye));
        let at = at.expect("the caller's BYE");
        let info = GoalStep::InDialog {
            method: InDialogMethod::Info,
            content_type: None,
            body: None,
            headers: Vec::new(),
        };
        for step in [GoalStep::Stray(stray), info, GoalStep::Stray(stray)].into_iter().rev() {
            let confirmed =
                Barrier::pred("confirmed", |s| s.leg("alice").phase() == LegPhase::Confirmed);
            caller.goals.insert(at, Goal::new(confirmed, step));
        }
    }
    for w in call.waivers() {
        assert_eq!(w.party.as_deref(), Some("alice"), "{name}: {w:?}");
        scene.h.waive(w);
    }
    run_built_actor_call(call, &env, &CallCtx::new()).await;
    let events = scene.h.recording().channel().snapshot();
    let sender = scene.alice.addr().to_string();
    let charged = sip_net_testkit::evaluate_rfc_findings(&events)
        .into_iter()
        .filter(|f| f.charged.as_deref() == Some(sender.as_str()))
        .map(|f| f.rule)
        .collect();
    scene.h.finish().await;
    charged
}

/// Each stray method, sent under every aim: each rule its waivers name is
/// one the audit charges its sender under some aim, so no derived waiver is
/// wider than the stray.
#[tokio::test(start_paused = true)]
async fn a_stray_s_waivers_are_the_rules_it_breaks_on_its_sender() {
    let mut unused = Vec::new();
    for method in StrayMethod::ALL {
        let mut charged = HashSet::new();
        for aim in AIMS {
            charged.extend(charged_by(Stray { method, aim }).await);
        }
        for rule in method.broken_rules() {
            if !charged.contains(rule.token()) {
                unused.push(format!("{method:?}: {} (charged {charged:?})", rule.token()));
            }
        }
    }
    assert!(unused.is_empty(), "{unused:#?}");
}
