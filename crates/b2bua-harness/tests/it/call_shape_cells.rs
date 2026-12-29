//! The generated call shapes (`callshapes::generator`) driven through the
//! B2BUA's transparent relay on the paused clock, each a full call judged by
//! every net at once: the RFC audit, the simulated UAs' dialog tables, the
//! SUT's per-turn model invariants, and the leak and reap checks of
//! [`B2buaScene::finish`]. A failing cell is named by all its dimension
//! values, first.
//!
//! The default lane runs the generator's fixed sample; the slow lane runs
//! every compatible cell. Both are split into tests that run in parallel.

use std::fmt::Display;
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};

use b2bua::config::B2buaConfig;
use b2bua_harness::{model_gate, B2buaScene, B2buaSut};
use callshapes::generator::{self, Cell, Ending, Winner};
use callshapes::shapes::default_binder;
use callshapes::CancelAt;
use scenario_harness::actor::{ActorScenario, ScenarioVerdict};
use scenario_harness::realcall::{run_actor_collecting, CallEnv};

/// The port the transfer target, charlie, answers on.
const CHARLIE_PORT: u16 = 5090;

/// A scene whose B2BUA routes every call to bob and authorizes a transfer
/// (`generator::REFER_KEY`), with charlie bound as the transfer target.
pub(crate) async fn refer_scene(name: &str) -> (B2buaScene, scenario_harness::Agent) {
    refer_scene_on(scenario_harness::Harness::new(name)).await
}

/// [`refer_scene`] on a harness the caller built, over the fabric it chose.
pub(crate) async fn refer_scene_on(
    h: scenario_harness::Harness,
) -> (B2buaScene, scenario_harness::Agent) {
    refer_scene_tuned(h, |_| {}).await
}

/// [`refer_scene_on`] with the B2BUA's config as `tune` leaves it.
pub(crate) async fn refer_scene_tuned(
    h: scenario_harness::Harness,
    tune: impl FnOnce(&mut B2buaConfig) + 'static,
) -> (B2buaScene, scenario_harness::Agent) {
    let scene = B2buaScene::on_harness(h, |bob_port| {
        B2buaSut::route_all_with_refer("127.0.0.1", bob_port).tune(tune)
    })
    .await;
    let charlie =
        scene.h.agent("charlie", &format!("127.0.0.1:{CHARLIE_PORT}")).await.transfer_target();
    (scene, charlie)
}

/// Which cells a pending SUT defect fails.
type CellsOf = fn(&Cell) -> bool;

/// Cells a SUT defect fails, each with the defect it names, pending the
/// decision on the defect: skipped and counted, never run green. Empty while
/// every compatible cell passes.
const PENDING_SUT_DEFECTS: &[(CellsOf, &str)] = &[];

/// Drive `cell`'s call, `scenario`, to its end on `scene`. A failure names the
/// model invariant a SUT turn broke since `since`, when one did, before what
/// the call met.
pub(crate) async fn plays(
    scene: &B2buaScene,
    env: &CallEnv<'_>,
    scenario: &dyn ActorScenario,
    cell: &dyn Display,
    since: model_gate::Mark,
) {
    let waivers = scenario.build(env).map(|call| call.waivers()).unwrap_or_default();
    waivers.into_iter().for_each(|w| scene.h.waive(w));
    if let ScenarioVerdict::Failure { at, cause } = run_actor_collecting(scenario, env).await {
        match model_gate::first_violation(since) {
            Some(broken) => {
                let broken = broken.lines().next().unwrap_or_default().to_string();
                panic!("cell {cell}: red because {broken}; then failed at {at}: {cause:?}")
            }
            None => panic!("cell {cell}: failed at {at}: {cause:?}"),
        }
    }
}

/// Drive one cell to its end and run every net over it.
async fn run_cell(cell: Cell) {
    let since = model_gate::Mark::now();
    let (scene, charlie) = refer_scene(&format!("cell {cell}")).await;
    let env = CallEnv::for_functional(
        &scene.alice,
        &scene.bob,
        Some(&charlie),
        scene.b2bua.addr,
        "X-Loadgen-Id",
        "cell-tok",
    );
    plays(&scene, &env, &generator::plan(&cell, default_binder()), &cell, since).await;
    let report = scene.finish().await;
    assert!(report.passed(), "cell {cell}: the RFC audit failed");
}

/// Run every cell of `cells` but the pending ones, and fail once.
fn run_cells(cells: Vec<Cell>) {
    let pending = |cell: &Cell| PENDING_SUT_DEFECTS.iter().any(|(holds, _)| holds(cell));
    let (skipped, played): (Vec<Cell>, Vec<Cell>) = cells.into_iter().partition(pending);
    if !skipped.is_empty() {
        println!("{} cells skipped pending a SUT decision", skipped.len());
    }
    run_each(played, run_cell);
}

/// `run` every cell of `cells` and fail once, naming each failing cell with
/// the first line of why. Each runs on a paused runtime of its own, dropped
/// with every task the call's nodes left on it: kept, they would wake at each
/// step of the clock of every later cell.
pub(crate) fn run_each<C: Copy + Display, F: Future<Output = ()>>(
    cells: Vec<C>,
    run: impl Fn(C) -> F,
) {
    let (of, mut failed) = (cells.len(), Vec::new());
    for cell in cells {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("a paused current-thread runtime");
        let ran = catch_unwind(AssertUnwindSafe(|| runtime.block_on(run(cell))));
        if let Err(payload) = ran {
            let why = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            let why = why.lines().next().unwrap_or_default().to_string();
            failed.push(if why.starts_with("cell ") { why } else { format!("cell {cell}: {why}") });
        }
    }
    assert!(failed.is_empty(), "{} of {of} cells failed:\n{}", failed.len(), failed.join("\n"));
}

/// The compatible cells ending with `ending` and won by `winner`.
fn cells_of(ending: Ending, winner: Option<Winner>) -> Vec<Cell> {
    generator::compatible_cells()
        .iter()
        .filter(|c| c.ending == ending && winner.is_none_or(|w| c.winner == w))
        .copied()
        .collect()
}

/// Part `part` (0..`of`) of the generator's fixed sample: the cells from
/// `len * part / of` up to `len * (part + 1) / of`, so the `of` parts hold
/// every cell of the sample exactly once and differ in size by one cell at
/// most.
fn sample_part(part: usize, of: usize) -> Vec<Cell> {
    let sample = generator::sample();
    let len = sample.len();
    sample[len * part / of..len * (part + 1) / of].to_vec()
}

/// One default-lane test per name, each running its part of the fixed sample
/// (every triple of dimension values), so the parts run in parallel and each
/// stays well inside the lane's per-test timeout on a loaded box. The part
/// count, `SAMPLE_PARTS`, is the number of names. The first part opens with
/// the callee's early UPDATEs then its re-INVITE, the sample's first cell.
macro_rules! sample_parts {
    ($($name:ident),+ $(,)?) => {
        const SAMPLE_PARTS: usize = [$(stringify!($name)),+].len();
        sample_parts!(@part 0; $($name),+);
    };
    (@part $part:expr; $name:ident $(, $rest:ident)*) => {
        #[test]
        fn $name() {
            run_cells(sample_part($part, SAMPLE_PARTS));
        }
        sample_parts!(@part $part + 1; $($rest),*);
    };
    (@part $part:expr;) => {};
}

sample_parts!(
    the_sample_of_call_shapes_part_01,
    the_sample_of_call_shapes_part_02,
    the_sample_of_call_shapes_part_03,
    the_sample_of_call_shapes_part_04,
    the_sample_of_call_shapes_part_05,
    the_sample_of_call_shapes_part_06,
    the_sample_of_call_shapes_part_07,
    the_sample_of_call_shapes_part_08,
    the_sample_of_call_shapes_part_09,
    the_sample_of_call_shapes_part_10,
    the_sample_of_call_shapes_part_11,
    the_sample_of_call_shapes_part_12,
    the_sample_of_call_shapes_part_13,
    the_sample_of_call_shapes_part_14,
    the_sample_of_call_shapes_part_15,
    the_sample_of_call_shapes_part_16,
);

/// One slow-lane test per slice of the compatible cells, so the slices run
/// in parallel.
macro_rules! slow_slice {
    ($name:ident, $ending:expr, $winner:expr) => {
        #[test]
        #[ignore = "slow lane: every generated call shape"]
        fn $name() {
            run_cells(cells_of($ending, $winner));
        }
    };
}

/// A slice too large for one slow-lane test, as [`SLOW_PARTS`] tests: part
/// `p` holds the cells from `len * p / SLOW_PARTS` up to the next part's.
macro_rules! slow_parts {
    ($name:ident, $ending:expr, $winner:expr) => {
        mod $name {
            use super::*;

            fn part(p: usize) -> Vec<Cell> {
                let all = cells_of($ending, $winner);
                let len = all.len();
                all.into_iter()
                    .skip(len * p / SLOW_PARTS)
                    .take(len * (p + 1) / SLOW_PARTS - len * p / SLOW_PARTS)
                    .collect()
            }

            slow_part!(part_0, 0);
            slow_part!(part_1, 1);
            slow_part!(part_2, 2);
            slow_part!(part_3, 3);
            slow_part!(part_4, 4);
            slow_part!(part_5, 5);
            slow_part!(part_6, 6);
            slow_part!(part_7, 7);
            slow_part!(part_8, 8);
            slow_part!(part_9, 9);
            slow_part!(part_10, 10);
            slow_part!(part_11, 11);
        }
    };
}

/// One part of a [`slow_parts`] slice.
macro_rules! slow_part {
    ($name:ident, $p:expr) => {
        #[test]
        #[ignore = "slow lane: every generated call shape"]
        fn $name() {
            run_cells(part($p));
        }
    };
}

/// The parts a [`slow_parts`] slice is cut into, each well inside the slow
/// lane's per-test limit.
const SLOW_PARTS: usize = 12;

slow_parts!(caller_bye_sole, Ending::CallerBye, Some(Winner::Sole));
slow_parts!(caller_bye_first_fork, Ending::CallerBye, Some(Winner::First));
slow_parts!(caller_bye_later_fork, Ending::CallerBye, Some(Winner::Later));
slow_parts!(caller_bye_unrung_fork, Ending::CallerBye, Some(Winner::Unrung));
slow_parts!(callee_bye_sole, Ending::CalleeBye, Some(Winner::Sole));
slow_parts!(callee_bye_first_fork, Ending::CalleeBye, Some(Winner::First));
slow_parts!(callee_bye_later_fork, Ending::CalleeBye, Some(Winner::Later));
slow_parts!(callee_bye_unrung_fork, Ending::CalleeBye, Some(Winner::Unrung));
slow_slice!(cancel_before_1xx, Ending::Cancel(CancelAt::BeforeProvisional), None);
slow_slice!(cancel_crossing_1xx, Ending::Cancel(CancelAt::CrossingProvisional), None);
slow_slice!(cancel_after_1xx, Ending::Cancel(CancelAt::AfterProvisional), None);
slow_slice!(cancel_then_early_bye, Ending::Cancel(CancelAt::AfterProvisionalThenEarlyBye), None);
slow_slice!(cancel_crossing_final, Ending::Cancel(CancelAt::CrossingFinal), None);
slow_slice!(cancel_after_final, Ending::Cancel(CancelAt::AfterFinal), None);
slow_slice!(ack_withheld, Ending::AckWithheld, None);
slow_slice!(bye_before_ack, Ending::ByeBeforeAck, None);
slow_slice!(keepalive_unanswered, Ending::KeepaliveUnanswered, None);
slow_slice!(prack_withheld, Ending::PrackWithheld, None);
slow_slice!(prack_unanswered, Ending::PrackUnanswered, None);
slow_slice!(notify_unanswered, Ending::NotifyUnanswered, None);
slow_slice!(bye_crossing_ack, Ending::ByeCrossingAck, None);

/// The one cell `SHAPE_CELL` names by its label (`by=… … xfer=…`), when set:
/// a failing cell of the lanes above, run alone.
#[tokio::test(start_paused = true)]
async fn the_cell_named_by_shape_cell() {
    let Ok(label) = std::env::var("SHAPE_CELL") else { return };
    let cell = generator::cells()
        .into_iter()
        .find(|c| c.to_string() == label)
        .unwrap_or_else(|| panic!("no cell is labelled {label:?}"));
    run_cell(cell).await;
}
