//! A caller who CANCELs and hangs up her early dialog still holds her
//! INVITE's client transaction (RFC 3261 §17.1.1): the generated call ends on
//! the INVITE's 487 though the CANCEL and the first copy of that 487 are lost
//! and the BYE has long drawn its 200.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use callshapes::generator::{self, Ending};
use callshapes::shapes::default_binder;
use callshapes::CancelAt;
use scenario_harness::actor::{run_actor_scenario, ScenarioVerdict};
use scenario_harness::realcall::{CallCtx, CallEnv};
use scenario_harness::{Harness, SIMULATED_TRANSIT_DELAY_MS};
use sip_net_testkit::{Fate, SendFate};

use crate::call_shape_cells::refer_scene_on;

const ALICE_PORT: u16 = 5060;

/// Lose the caller's first CANCEL, and the first 487 to her INVITE.
fn first_cancel_and_487_lost() -> SendFate {
    let (cancels, refusals) = (AtomicUsize::new(0), AtomicUsize::new(0));
    Arc::new(move |src, dst, raw| {
        let id = sip_message::sniff::identity(raw);
        let first = |seen: &AtomicUsize| seen.fetch_add(1, Ordering::SeqCst) == 0;
        let cancel = src.port() == ALICE_PORT && id.method == Some("CANCEL");
        let refusal = dst.port() == ALICE_PORT && id.status == Some(487);
        if cancel && first(&cancels) || refusal && first(&refusals) {
            Fate::Lose
        } else {
            Fate::Deliver
        }
    })
}

#[tokio::test(start_paused = true)]
async fn an_early_bye_past_a_lost_cancel_awaits_the_invites_487() {
    let ending = Ending::Cancel(CancelAt::AfterProvisionalThenEarlyBye);
    let cell = *generator::compatible_cells().iter().find(|c| c.ending == ending).unwrap();
    let h = Harness::with_transit_delay_and_send_fate(
        "early-bye-past-a-lost-487",
        SIMULATED_TRANSIT_DELAY_MS,
        first_cancel_and_487_lost(),
    );
    let (scene, charlie) = refer_scene_on(h).await;
    let env = CallEnv::for_functional(
        &scene.alice,
        &scene.bob,
        Some(&charlie),
        scene.b2bua.addr,
        "X-Loadgen-Id",
        "cell-tok",
    );
    let plan = generator::plan(&cell, default_binder());
    let ctx = CallCtx::new();
    scene.h.note_losses(ctx.loss_notes(), &scene.alice, &[&scene.bob, &charlie]);
    let verdict = run_actor_scenario(&plan, &env, &ctx).await;
    assert!(
        matches!(&verdict, ScenarioVerdict::Success { branch } if *branch == "abandoned"),
        "cell {cell}: {verdict:?}"
    );
    assert!(scene.finish().await.passed(), "cell {cell}: the RFC audit failed");
}
