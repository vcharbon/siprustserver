//! The shape a run's calls take: a generated cell between the caller and one
//! callee, a transferee beside them, or a call the B2BUA moves to its second
//! destination (`CALLFUZZ_SHAPE=failover`, [`callfuzz::failover`]). Each says
//! what it draws, its parties and the B2BUA it crosses.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::SecondDestination;
use b2bua::decision::ScriptedDecisionEngine;
use b2bua::B2buaConfig;
use b2bua_harness::{B2buaScene, B2buaSut};
use callfuzz::{failover, FuzzConfig, FuzzWrap, Policy, Rng};
use callshapes::failover::{Cell as Switch, Fails, FAILOVER_ON, SECOND};
use callshapes::generator;
use callshapes::shapes::default_binder;
use scenario_harness::actor::Branch;
use scenario_harness::realcall::CallEnv;
use scenario_harness::{Agent, Harness};

/// The port of the party beside the caller and `bob`.
pub(super) const THIRD_PORT: u16 = 5090;

/// How long the first destination rings before the B2BUA gives it up, in ms:
/// past every ring a refusing one draws and off the parties' round delays, so
/// no act of theirs ties with it.
const NO_ANSWER_MS: i64 = 15_130;

/// Which shape a run's calls take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Family {
    Cell,
    Failover,
}

impl Family {
    /// The one `CALLFUZZ_SHAPE` names, `cell` when unset.
    pub(super) fn asked() -> Self {
        match std::env::var("CALLFUZZ_SHAPE").as_deref() {
            Err(_) | Ok("cell") => Family::Cell,
            Ok("failover") => Family::Failover,
            Ok(other) => panic!("CALLFUZZ_SHAPE={other:?} is neither cell nor failover"),
        }
    }

    /// What the calls of this shape draw under `config`.
    pub(super) fn config(self, config: FuzzConfig) -> FuzzConfig {
        match self {
            Family::Cell => config,
            Family::Failover => failover::config(config),
        }
    }

    /// The call `seed` draws.
    pub(super) fn draw(self, seed: u64) -> Drawn {
        let cells = generator::compatible_cells();
        match self {
            Family::Cell => {
                let nth = Rng::new(seed).fork("cell").below(cells.len() as u64);
                Drawn::Cell(cells[nth as usize])
            }
            Family::Failover => Drawn::Failover(failover::cell_of(seed, &FAILOVER_ON)),
        }
    }
}

/// The call a seed drew.
#[derive(Debug, Clone, Copy)]
pub(super) enum Drawn {
    Cell(generator::Cell),
    Failover(Switch),
}

impl fmt::Display for Drawn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Drawn::Cell(cell) => cell.fmt(f),
            Drawn::Failover(cell) => cell.fmt(f),
        }
    }
}

impl Drawn {
    /// The parties an echo draw picks among: the third only on a cell that
    /// transfers.
    pub(super) fn echo_parties(&self) -> &'static [&'static str] {
        match self {
            Drawn::Cell(cell) if cell.transfer == generator::Transferred::None => &["alice", "bob"],
            Drawn::Cell(_) => &["alice", "bob", "charlie"],
            Drawn::Failover(_) => &["alice", "bob", SECOND],
        }
    }

    /// How long past the call's end the B2BUA may still try a destination of
    /// it: one that answers nothing takes no CANCEL (RFC 3261 §9.1), so its
    /// INVITE goes on to Timer B (§17.1.1.2).
    pub(super) fn gives_up_after(&self) -> Duration {
        match self {
            Drawn::Failover(cell) if cell.fails == Fails::Dead => Duration::from_secs(33),
            _ => Duration::ZERO,
        }
    }

    /// The call under the fuzzer, drawing from `seed`.
    pub(super) fn wrap(&self, seed: u64, config: FuzzConfig) -> FuzzWrap {
        let cell = match self {
            Drawn::Cell(cell) => cell,
            Drawn::Failover(cell) => return failover::wrap(seed, *cell, config),
        };
        let plan = generator::probed_plan(cell, default_binder());
        let refuse = plan.refusable();
        FuzzWrap {
            id: "fz_cell",
            inner: Arc::new(plan),
            policy: Policy {
                cancel_endings: Some(Branch::CANCEL_RACES),
                callee_reliable: true,
                callee_roles: &["bob"],
            },
            config: FuzzConfig { refuse, ..config },
        }
    }

    /// The lane's scene on `net`, its B2BUA's config as `tune` leaves it, and
    /// the third party.
    pub(super) async fn scene(
        &self,
        net: Harness,
        tune: impl FnOnce(&mut B2buaConfig) + 'static,
    ) -> (B2buaScene, Agent) {
        if let Drawn::Cell(_) = self {
            return super::super::call_shape_cells::refer_scene_tuned(net, tune).await;
        }
        let scene = B2buaScene::on_harness(net, |bob_port| {
            let second = SecondDestination {
                host: "127.0.0.1".into(),
                port: THIRD_PORT,
                failover_on: FAILOVER_ON.to_vec(),
                no_answer_ms: Some(NO_ANSWER_MS),
                second_no_answer_ms: None,
                features: None,
            };
            let engine =
                ScriptedDecisionEngine::route_all_with_second("127.0.0.1", bob_port, second, None);
            B2buaSut::builder(Arc::new(engine)).tune(tune)
        })
        .await;
        let second = scene.h.agent(SECOND, &format!("127.0.0.1:{THIRD_PORT}")).await;
        (scene, second)
    }

    /// The environment of the call of `token` on `scene`, `third` its party.
    pub(super) fn env<'a>(
        &self,
        scene: &'a B2buaScene,
        third: &'a Agent,
        token: &str,
    ) -> CallEnv<'a> {
        let charlie = matches!(self, Drawn::Cell(_)).then_some(third);
        let to = scene.b2bua.addr;
        let env =
            CallEnv::for_functional(&scene.alice, &scene.bob, charlie, to, "X-Loadgen-Id", token);
        match self {
            Drawn::Cell(_) => env,
            Drawn::Failover(_) => env.with_bob2(third),
        }
    }
}
