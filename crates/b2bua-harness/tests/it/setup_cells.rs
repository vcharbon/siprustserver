//! How a call sets up through one destination or two (`callshapes::setup`),
//! driven through the B2BUA on the paused clock in each way it shows a
//! destination's provisionals to the caller, each call judged by the nets of
//! [`super::call_shape_cells`] and by [`one_source_a_dialog`].
//!
//! The default lane runs the list's fixed sample; the slow lane runs every
//! cell. Both are split into tests that run in parallel.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{route_to, SecondDestination};
use b2bua::decision::{NewCallResponse, RouteDecision, ScriptedDecisionEngine};
use b2bua_harness::{model_gate, B2buaScene, B2buaSut};
use call::features::{
    FeatureActivations, Relay18xMessages, RelayFirst18xStrategy, RelayFirst18xTo180Feature,
};
use callshapes::failover::SECOND;
use callshapes::setup::{self, Cell, Mode, Setup, REFUSAL};
use callshapes::shapes::default_binder;
use scenario_harness::realcall::CallEnv;
use scenario_harness::{Harness, RunReport};
use sip_message::header::HeaderName;
use sip_message::{CustomParser, SipMessage, SipParser, SipResponse};

use super::call_shape_cells::{plays, run_each};

/// The port the second destination answers on.
const SECOND_PORT: u16 = 5090;

/// How long a destination may ring before the B2BUA gives it up, in ms.
const NO_ANSWER_MS: i64 = 15_130;

/// Past the Timer B (64·T1, RFC 3261 §17.1.1.2) of a destination nothing
/// comes back from.
const PAST_TIMER_B: Duration = Duration::from_secs(33);

/// What `route` activates for `mode`.
pub(crate) fn features(route: RouteDecision, mode: Mode) -> FeatureActivations {
    let mut features = route.features;
    let strategy = match mode {
        Mode::Transparent => return features,
        Mode::Unreliable => RelayFirst18xStrategy::DropSdp,
        Mode::PrackedHere | Mode::PrackedHereAlone => RelayFirst18xStrategy::FakePrack,
    };
    features.relay_first_18x_to_180 =
        Some(RelayFirst18xTo180Feature { strategy, messages: Relay18xMessages::First });
    if mode == Mode::Unreliable {
        features.withhold_option_tags = Some(vec!["100rel".to_string()]);
    }
    features
}

/// The decisions of `cell`: every call to `bob`, then to the second
/// destination where the cell has one.
fn decisions(cell: &Cell, bob: u16) -> ScriptedDecisionEngine {
    const HOST: &str = "127.0.0.1";
    let features = features(route_to(HOST, bob), cell.mode);
    if cell.failed.is_none() {
        let route = move |_: &_| {
            let mut route = route_to(HOST, bob);
            route.no_answer_ms = Some(NO_ANSWER_MS);
            route.features = features.clone();
            NewCallResponse::Route(route)
        };
        return ScriptedDecisionEngine::builder().fallback(route).build();
    }
    let second = SecondDestination {
        host: HOST.into(),
        port: SECOND_PORT,
        failover_on: vec![REFUSAL],
        no_answer_ms: Some(NO_ANSWER_MS),
        second_no_answer_ms: Some(NO_ANSWER_MS),
        features: Some(features),
    };
    ScriptedDecisionEngine::route_all_with_second(HOST, bob, second, None)
}

/// Drive one cell to its end and run every net over it.
async fn run_cell(cell: Cell) {
    let since = model_gate::Mark::now();
    let scene = B2buaScene::on_harness(Harness::new(format!("setup {cell}")), |bob| {
        B2buaSut::builder(Arc::new(decisions(&cell, bob)))
    })
    .await;
    let bob2 = scene.h.agent(SECOND, &format!("127.0.0.1:{SECOND_PORT}")).await;
    let sut = scene.b2bua.addr;
    let env = CallEnv::for_functional(&scene.alice, &scene.bob, None, sut, "X-Loadgen-Id", "s")
        .with_bob2(&bob2);
    let call = Setup { id: "setup_cell", cell, binder: default_binder() };
    plays(&scene, &env, &call, &cell, since).await;
    if cell.holds_a_dead_one() {
        scene.h.advance(PAST_TIMER_B).await;
    }
    let alice = scene.alice.addr();
    let report = scene.finish().await;
    assert!(report.passed(), "cell {cell}: the RFC audit failed");
    offered_100rel_as_the_mode_says(&report, sut, cell.mode);
    if cell.mode != Mode::Transparent {
        one_bare_180_at_most(&report, sut, alice);
    }
    one_source_a_dialog(&report, sut, alice);
    let rang_first = cell.failed.is_some_and(|(rings, _)| rings.first.is_some());
    if cell.mode != Mode::Transparent && rang_first && cell.answered() {
        the_second_answers_in_its_own_dialog(&report, sut, alice);
    }
}

/// The responses `sut` sent `alice`, in order.
fn responses(report: &RunReport, sut: SocketAddr, alice: SocketAddr) -> Vec<SipResponse> {
    let entries = report.entries();
    let sent = entries.iter().filter(|e| e.from == sut && e.to == alice);
    sent.filter_map(|e| match CustomParser::new().parse(&e.raw) {
        Ok(SipMessage::Response(resp)) => Some(resp),
        _ => None,
    })
    .collect()
}

/// Each destination's INVITE offers `100rel` in every mode but
/// [`Mode::Unreliable`]: without it a destination would ring unreliably (RFC
/// 3262 §3) and the call would play another cell than its own.
fn offered_100rel_as_the_mode_says(report: &RunReport, sut: SocketAddr, mode: Mode) {
    let mut invites = 0;
    for entry in report.entries().iter().filter(|e| e.from == sut) {
        let Ok(SipMessage::Request(req)) = CustomParser::new().parse(&entry.raw) else {
            continue;
        };
        if req.method() != "INVITE" {
            continue;
        }
        invites += 1;
        let offered = req.raw(HeaderName::Supported).any(|line| line.contains("100rel"));
        assert_eq!(offered, mode != Mode::Unreliable, "100rel offered to a destination");
    }
    assert!(invites > 0, "no destination was invited");
}

/// A masking mode shows the caller one `180` at most, with no description and
/// nothing to PRACK, whatever the destinations rang with.
fn one_bare_180_at_most(report: &RunReport, sut: SocketAddr, alice: SocketAddr) {
    let shown = responses(report, sut, alice);
    let rings: Vec<&SipResponse> =
        shown.iter().filter(|r| (101..200).contains(&r.status())).collect();
    assert!(rings.len() <= 1, "{} provisionals shown", rings.len());
    for ring in rings {
        let bare = ring.sdp().is_none() && !ring.has(&HeaderName::RSeq);
        assert!(ring.status() == 180 && bare, "a {} that is no bare 180", ring.status());
    }
}

/// Every description the caller's INVITE drew on one dialog names one source:
/// she ignores a second one there (RFC 3261 §13.2.1), so another callee's opens
/// a dialog of its own (§12.1.2).
fn one_source_a_dialog(report: &RunReport, sut: SocketAddr, alice: SocketAddr) {
    let mut sources: HashMap<String, String> = HashMap::new();
    for resp in responses(report, sut, alice) {
        let (Some(tag), Some(sdp)) = (resp.to().tag(), resp.sdp()) else { continue };
        let sdp = String::from_utf8_lossy(sdp);
        let source: Vec<&str> =
            sdp.lines().filter(|l| l.starts_with("c=") || l.starts_with("m=")).collect();
        let source = source.join(" ");
        let first = sources.entry(tag.to_string()).or_insert_with(|| source.clone());
        assert_eq!(*first, source, "two descriptions under the To-tag {tag}");
    }
}

/// The caller, shown a bare 180 for a first destination's ringing, gets the
/// second one's answer in another dialog (RFC 3261 §12.1.2).
fn the_second_answers_in_its_own_dialog(report: &RunReport, sut: SocketAddr, alice: SocketAddr) {
    let responses = responses(report, sut, alice);
    let of_status = |statuses: Range<u16>| {
        let mut all = responses
            .iter()
            .filter(|r| r.cseq().method() == "INVITE" && statuses.contains(&r.status()));
        all.next().and_then(|r| r.to().tag().map(str::to_string))
    };
    let (rang, answered) = (of_status(101..200), of_status(200..300));
    assert!(rang.is_some() && answered.is_some(), "a ringing and an answer were shown");
    assert_ne!(rang, answered, "the second destination answered in the first one's dialog");
}

/// Part `part` (0..`of`) of `cells`: every cell is in exactly one part, and
/// neighbours, which differ least, in different ones.
fn part(cells: &[Cell], part: usize, of: usize) -> Vec<Cell> {
    cells.iter().skip(part).step_by(of).copied().collect()
}

/// One test per name, each running its part of the cells, under the attributes
/// in brackets.
macro_rules! parts {
    (@one [$($attrs:tt)*] $cells:expr, $of:expr, $name:ident, $n:expr) => {
        #[test]
        $($attrs)*
        fn $name() {
            run_each(part(&$cells, $n, $of), run_cell);
        }
    };
    ($attrs:tt $cells:expr, $of:expr; $($name:ident $n:expr),+ $(,)?) => {
        $(parts!(@one $attrs $cells, $of, $name, $n);)+
    };
}

parts!(
    [] setup::sample(), 16;
    the_sample_part_00 0, the_sample_part_01 1, the_sample_part_02 2, the_sample_part_03 3,
    the_sample_part_04 4, the_sample_part_05 5, the_sample_part_06 6, the_sample_part_07 7,
    the_sample_part_08 8, the_sample_part_09 9, the_sample_part_10 10, the_sample_part_11 11,
    the_sample_part_12 12, the_sample_part_13 13, the_sample_part_14 14, the_sample_part_15 15,
);

parts!(
    [#[ignore = "slow lane: every way a call sets up"]] setup::cells(), 32;
    every_cell_00 0, every_cell_01 1, every_cell_02 2, every_cell_03 3,
    every_cell_04 4, every_cell_05 5, every_cell_06 6, every_cell_07 7,
    every_cell_08 8, every_cell_09 9, every_cell_10 10, every_cell_11 11,
    every_cell_12 12, every_cell_13 13, every_cell_14 14, every_cell_15 15,
    every_cell_16 16, every_cell_17 17, every_cell_18 18, every_cell_19 19,
    every_cell_20 20, every_cell_21 21, every_cell_22 22, every_cell_23 23,
    every_cell_24 24, every_cell_25 25, every_cell_26 26, every_cell_27 27,
    every_cell_28 28, every_cell_29 29, every_cell_30 30, every_cell_31 31,
);

/// The one cell `SETUP_CELL` names by its label (`mode=… ends=…`), when set: a
/// failing cell of the lanes above, run alone.
#[tokio::test(start_paused = true)]
async fn the_cell_named_by_setup_cell() {
    let Ok(label) = std::env::var("SETUP_CELL") else { return };
    let cell = setup::cells()
        .iter()
        .find(|c| c.to_string() == label)
        .unwrap_or_else(|| panic!("no cell is labelled {label:?}"));
    run_cell(*cell).await;
}
