//! The shape a run's calls take: a generated cell between the caller and one
//! callee, a transferee beside them, or a call the B2BUA moves to its second
//! destination (`CALLFUZZ_SHAPE=failover`, [`callfuzz::failover`]). Each says
//! what it draws, its parties and the B2BUA it crosses.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{route_to, SecondDestination};
use b2bua::decision::ScriptedDecisionEngine;
use b2bua::B2buaConfig;
use b2bua_harness::{B2buaScene, B2buaSut};
use callfuzz::relayed_18x::Asked;
use callfuzz::{failover, FuzzConfig, FuzzWrap, Policy, Rng};
use callshapes::failover::{Cell as Switch, Crossing, Fails, System, FAILOVER_ON, SECOND};
use callshapes::generator;
use callshapes::setup::Mode;
use callshapes::shapes::default_binder;
use scenario_harness::actor::Branch;
use scenario_harness::realcall::CallEnv;
use scenario_harness::{Agent, Harness};

use crate::setup_cells::features;

/// The port of the party beside the caller and `bob`.
pub(super) const THIRD_PORT: u16 = 5090;

/// How long the first destination rings before the B2BUA gives it up, in ms:
/// past every ring a refusing one draws and off the parties' round delays, so
/// no act of theirs ties with it.
const NO_ANSWER_MS: i64 = 15_130;

/// How long a party of a call that moves may wait for its next step: past a
/// first destination given up at [`NO_ANSWER_MS`], its 18x held on its way,
/// and a second one that rings until its caller gives up.
const MOVED_CALL_WAIT: Duration = Duration::from_secs(40);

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
            Family::Failover => {
                Drawn::Failover(failover::cell_of(seed, &FAILOVER_ON), draw_side(seed))
            }
        }
    }
}

/// What the B2BUA of a failover call is told to do with it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Side {
    mode: Mode,
    /// It gives up a second destination past [`NO_ANSWER_MS`] of ringing.
    gives_up: bool,
}

/// The side the call of `seed` draws, evenly.
fn draw_side(seed: u64) -> Side {
    let mut rng = Rng::new(seed).fork("side");
    let mode = *rng.pick(&[Mode::Transparent, Mode::Unreliable, Mode::PrackedHere]);
    Side { mode, gives_up: rng.chance(50) }
}

impl Side {
    /// What the draws of one run meet: the mode and who gives up a second
    /// destination that never answers.
    pub(super) fn met(self) -> (Mode, bool) {
        (self.mode, self.gives_up)
    }

    /// This side as `cell` can meet it: its early UPDATE rides a session the
    /// caller is shown.
    pub(super) fn of(self, cell: &Switch) -> Side {
        let updates = matches!(cell.crossing, Crossing::UpdateAhead | Crossing::UpdateBehind);
        if updates {
            Side { mode: Mode::Transparent, ..self }
        } else {
            self
        }
    }

    fn system(self) -> System {
        System { masks: self.mode != Mode::Transparent, gives_up: self.gives_up }
    }
}

impl fmt::Display for Side {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let by = if self.gives_up { "system" } else { "caller" };
        write!(f, "mode={} given-up-by={by}", self.mode)
    }
}

/// The call a seed drew.
#[derive(Debug, Clone, Copy)]
pub(super) enum Drawn {
    Cell(generator::Cell),
    Failover(Switch, Side),
}

impl fmt::Display for Drawn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Drawn::Cell(cell) => cell.fmt(f),
            Drawn::Failover(cell, side) => write!(f, "{cell} {}", side.of(cell)),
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
            Drawn::Failover(..) => &["alice", "bob", SECOND],
        }
    }

    /// What the B2BUA was told to do with the 18x of the call.
    pub(super) fn asked_18x(&self) -> Asked {
        match self {
            Drawn::Failover(cell, side) if side.of(cell).mode != Mode::Transparent => Asked::One,
            _ => Asked::Each,
        }
    }

    /// How long past the call's end the B2BUA may still try a destination of
    /// it: one that answers nothing takes no CANCEL (RFC 3261 §9.1), so its
    /// INVITE goes on to Timer B (§17.1.1.2).
    pub(super) fn gives_up_after(&self) -> Duration {
        match self {
            Drawn::Failover(cell, _) if cell.fails == Fails::Dead => Duration::from_secs(33),
            _ => Duration::ZERO,
        }
    }

    /// The call under the fuzzer, drawing from `seed`.
    pub(super) fn wrap(&self, seed: u64, config: FuzzConfig) -> FuzzWrap {
        let cell = match self {
            Drawn::Cell(cell) => cell,
            Drawn::Failover(cell, side) => {
                return failover::wrap(seed, *cell, side.of(cell).system(), config);
            }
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
        let Drawn::Failover(cell, side) = *self else {
            return super::super::call_shape_cells::refer_scene_tuned(net, tune).await;
        };
        let side = side.of(&cell);
        let scene = B2buaScene::on_harness(net, |bob_port| {
            let second = SecondDestination {
                host: "127.0.0.1".into(),
                port: THIRD_PORT,
                failover_on: FAILOVER_ON.to_vec(),
                no_answer_ms: Some(NO_ANSWER_MS),
                second_no_answer_ms: side.gives_up.then_some(NO_ANSWER_MS),
                features: Some(features(route_to("127.0.0.1", bob_port), side.mode)),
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
            Drawn::Failover(..) => {
                CallEnv { wait_ceiling: Some(MOVED_CALL_WAIT), ..env.with_bob2(third) }
            }
        }
    }
}
