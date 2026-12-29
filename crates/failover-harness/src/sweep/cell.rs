//! One cell of the sweep: the shape's call placed on [`PRIMARY`], cut at one
//! turn point by one incident struck on the harness, driven until the cluster
//! holds nothing of it, and judged by the rows of the window table its
//! measured tier opens (ADR-0055 §11). Every check panics: the RFC audit, the
//! model invariants and the tier gate when the harness drops; here, the
//! parties' verdict, every party's request answered, no node holding
//! anything of the call (no copy, call timer or SIP transaction:
//! [`crate::assert_call_fully_released`]), no limiter set left, none freed
//! by its lease while a copy that knows the call ended survived
//! ([`end_known`]), nothing of any call on any
//! worker past the copy lifetime
//! ([`crate::FailoverHarness::tear_down`]), its CDR count
//! and the shape's check of every CDR. A Guaranteed cell
//! fires no row, and the evidence rule ends none of its calls. A call whose
//! caller had heard nothing at the strike may fail, with no CDR, only as a
//! new call fails fast ([`new_call`]). The parties of a call promised nothing
//! ([`quiet::is_promised_nothing`]) are not judged, every other check holds.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use b2bua::cdr::CdrRecord;
use b2bua::repl::SyncLevel;
use scenario_harness::absorption::GivenUp;
use scenario_harness::actor::{
    run_actor_scenario_observed, ObservedState, ScenarioVerdict, StateInner,
};
use scenario_harness::realcall::CallCtx;
use sip_message::Method;
use sip_net_testkit::{CaptureIndex, RecordedSipEntry};

use super::aftermath::Aftermath;
use super::at::At;
use super::end_known::{self, Survival};
use super::parties::{self, Parties, ALICE};
use super::quiet::{self, Silence};
use super::stopping::MetByTheExit;
use super::uncut::Observed;
use super::window::{self, Windows};
use super::SweepShape;
use super::{new_call, service_deadline, taken};
use crate::cluster::{Cluster, ClusterRecipe};
use crate::incident::Incident;
use crate::roles::Placement;
use crate::turn_points::{HeldTurn, Released, Turn, TurnPoint};
use crate::windows::{self, CutFacts, Kind, Row, Strike, Tier};
use crate::OwnedLapses;

/// The worker every cell places its call on; the other is its backup.
pub const PRIMARY: &str = "b1";

/// The step the cell's clock moves by once the parties are done, answering
/// what the cluster still sends between steps.
const SETTLE_STEP: Duration = Duration::from_millis(200);
/// How long the cluster has to forget the call once the parties are done:
/// past a keepalive interval and its timeout, and past the replica TTL a reap
/// waits out.
const SETTLE_BUDGET: Duration = Duration::from_secs(900);

/// Where and how a cell is cut.
#[derive(Clone, Copy, Debug)]
pub struct Cut {
    pub at: At,
    pub incident: Incident,
}

/// What a cell measured, kept whether it passes or not: its tier and the
/// rows that fired in it.
#[derive(Clone, Debug, Default)]
pub struct CellReport {
    pub tier: Option<Tier>,
    /// The ids of the rows that fired, in the order they fired, once each.
    pub fired: Vec<&'static str>,
    /// The evidence rule ended a call of the cell.
    pub evidence: bool,
    /// The uncut run's window of each cut point of its call.
    pub windows: Windows,
    /// The uncut run's silences.
    pub silences: Vec<Silence>,
    /// When its last message was over, in ms from its placement.
    pub over_ms: u64,
    /// What the exit of a primary that stops on purpose met.
    pub met_by_the_exit: MetByTheExit,
    /// How long no message of the call had been on any hop when the incident
    /// struck.
    pub silent_for: Duration,
    /// The nodes whose transaction layer sent held messages at their bound
    /// in the run, before the strike or after it, once each.
    pub bound_passed_on: Vec<String>,
    /// What the parties observed and the CDRs the call left.
    pub observed: Observed,
    /// The caller had heard no response when the incident struck: its call
    /// was never accepted, and a new call fails fast (`new_call`).
    pub unaccepted: bool,
    /// How an unaccepted call broke the new-call rule; `None` when it held,
    /// or the call was accepted.
    pub new_call_departure: Option<String>,
    /// Every SIP datagram of the run, kept only for a cell run with its
    /// report.
    pub entries: Vec<RecordedSipEntry>,
    /// When a service deadline of the shape expired between an unannounced
    /// kill and the takeover (`service_deadline`): the cell is compared
    /// with the uncut run only before that instant, and its parties' clean
    /// goal drop is owed. The strike's instant is the last datagram sent
    /// before it.
    pub deadline_in_the_takeover: Option<u64>,
    /// The calls whose set the limiter's lease freed in the run, and those
    /// of them it freed before the parties ended: an ended call's set
    /// unreleased, or a live call's uncounted.
    pub lease_freed: u64,
    pub lease_freed_while_up: u64,
    /// The primary died with what may end the call unknown to the survivor:
    /// its last write, whatever turn wrote it, never reached the backup, or
    /// a BYE sent to it was never delivered.
    pub end_lost: bool,
}

impl CellReport {
    /// Note that `node`'s transaction layer sent held messages at their bound.
    fn passed_on(&mut self, node: String) {
        if !self.bound_passed_on.contains(&node) {
            self.bound_passed_on.push(node);
        }
    }

    fn fire(&mut self, row: &'static Row) {
        if !self.fired.contains(&row.id) {
            self.fired.push(row.id);
        }
    }
}

/// What the exit of the primary at `primary` met.
fn met_by_the_exit(cluster: &Cluster, primary: SocketAddr, aftermath: &Aftermath) -> MetByTheExit {
    let Some(asked_ms) = aftermath.asked_ms() else { return MetByTheExit::default() };
    MetByTheExit {
        asked: true,
        crossed: quiet::is_read_about(primary, &cluster.fh.sip_entries(), asked_ms),
        kept: cluster.proxy.link_counters().to_the_other > 0,
        held_for: aftermath.held_for(),
    }
}

/// Notes in `cell` what the uncut `call`, placed at `placed_ms`, gives to cut: its silences,
/// its end and the window of each turn point.
fn measure_uncut(
    cell: &mut CellReport,
    cluster: &Cluster,
    call: (&str, &[Turn]),
    primary: (&str, SocketAddr),
    placed_ms: u64,
) {
    let ((call_ref, turns), points) = (call, cluster.fh.turn_points());
    let entries = cluster.fh.sip_entries();
    let turn_before = |place| points.turn_before(call_ref, place);
    cell.over_ms = quiet::over_ms(&entries).saturating_sub(placed_ms);
    cell.silences = quiet::silences(&entries, placed_ms, primary.1, turn_before);
    cell.windows = window::measure(points, call_ref, turns, &entries, primary);
}

/// Run one cell named `name` at the sync `level`; `None` runs the shape uncut.
/// `report` keeps the cell's unified report under `target/seq-reports/`, and
/// its capture in what it measured. `owned` holds the cell's lease to a
/// known defect's lapses ([`crate::FailoverHarness::lapses_owned_by`]).
/// What it measured lands in `measured` before any check. Returns the turns
/// the call took at its primary. Panics on any finding. The run ends once
/// the cluster stays clear for a whole step: what a party sent as the
/// cluster forgot the call (a hop ACK, a stray's answer) has landed, no
/// party's final awaits its ACK and no party's request its answer.
pub async fn run_cell(
    shape: &dyn SweepShape,
    name: &str,
    cut: Option<Cut>,
    level: SyncLevel,
    report: bool,
    owned: Option<OwnedLapses>,
    measured: &Mutex<CellReport>,
) -> Vec<Turn> {
    let mut cluster = start_cluster(shape, name, cut, level).await;
    if !report {
        cluster.fh.disarm_report_on_drop();
    }
    if let Some(owned) = owned {
        cluster.fh.lapses_owned_by(owned);
    }
    let parties = Parties::bind(&cluster.fh, &shape.shared_callees()).await;
    let placement = cluster.place_next_call(&parties.alice, PRIMARY);
    let primary_addr = cluster.node(&placement.primary).sip_addr();
    let delay = shape.replication_delay_ms();
    if delay > 0 {
        cluster.fh.delay(&placement.primary, &placement.backup, delay);
        cluster.fh.delay(&placement.backup, &placement.primary, delay);
    }
    let turn_points = cluster.fh.turn_points().clone();
    let placed_ms = now_ms(&cluster);
    let mut awaited = cut.map(|c| c.at.awaited(&turn_points));

    let scenario = shape.scenario();
    let mut env = parties.env(cluster.proxy.addr(), name);
    shape.call_env(&mut env);
    let ctx = CallCtx::new();
    let run = run_actor_scenario_observed(&*scenario, &env, &ctx);
    tokio::pin!(run);

    let mut verdict = None;
    let mut struck = None;
    let mut unaccepted = false;
    let mut struck_ms = 0;
    let mut silent_for = Duration::ZERO;
    let mut aftermath = Aftermath::default();
    let mut call_ref: Option<String> = None;
    let mut settled = Duration::ZERO;
    let mut was_clear = false;
    let mut lease_freed_while_up = 0;
    loop {
        tokio::select! {
            biased;
            held = async { awaited.as_mut().expect("guarded").reached().await }, if awaited.is_some() => {
                awaited = None;
                let cut = cut.expect("armed");
                let alice = ALICE.parse().expect("alice's address");
                let entries = cluster.fh.sip_entries();
                struck_ms = entries.iter().map(|e| e.sent_ms).max().unwrap_or(0);
                silent_for = quiet::silent_for(&entries, now_ms(&cluster));
                unaccepted =
                    !cut.incident.loses_no_worker() && !new_call::accepted(entries, alice);
                if !cut.incident.is_planned() {
                    quiet::excuse_what_dies_unread(shape, silent_for, &cluster.fh);
                }
                let strike = strike(&mut cluster, &placement, cut, held);
                if goal_drop_row(strike, level).is_some() {
                    ctx.accept_clean_ends();
                }
                if cut.incident.kills_the_primary() {
                    ctx.accept_lost_provisionals();
                }
                struck = Some(strike);
                aftermath = Aftermath::of(cut.incident, &mut cluster, &placement.primary);
            }
            () = tokio::time::sleep_until(aftermath.next_at()), if aftermath.pending() => {
                aftermath.act(&mut cluster, &placement).await;
            }
            v = &mut run, if verdict.is_none() => {
                verdict = Some(v);
                lease_freed_while_up = cluster.limiter.stats().lease_expired_calls;
            }
            () = tokio::time::sleep(SETTLE_STEP), if verdict.is_some() => {
                let answered = parties.answer_strays().await;
                let awaiting_ack = parties.repeat_unacked_finals().await;
                let awaiting_answer = parties.repeat_unanswered_requests().await;
                settled += SETTLE_STEP;
                let call = call_ref.get_or_insert_with(|| first_call(&cluster, name));
                let clear = cluster.is_clear_of(call).await;
                let pending = aftermath.pending();
                let quiet = clear
                    && awaited.is_none()
                    && !pending
                    && !answered
                    && !awaiting_ack
                    && !awaiting_answer;
                if quiet && was_clear || settled >= SETTLE_BUDGET {
                    break;
                }
                was_clear = quiet;
            }
        }
    }

    if let Some(cut) = cut.filter(|_| awaited.is_some()) {
        panic!("[{name}] the call never reached {}", cut.at.label());
    }
    let call_ref = call_ref.unwrap_or_else(|| first_call(&cluster, name));
    let (verdict, obs) = verdict.expect("the parties finished");
    eprintln!("[{name}] the parties ended: {verdict:?}");
    let turns = turn_points.turns(&call_ref);
    let cdrs = cdrs_of(&cluster, &call_ref);

    let observed = Observed::of(
        cluster.fh.sip_entries(),
        &parties::addresses(),
        &shape.shared_callees(),
        &cdrs,
    );
    let mut cell = CellReport {
        tier: cluster.fh.tier(),
        observed,
        unaccepted,
        silent_for,
        lease_freed: cluster.limiter.stats().lease_expired_calls,
        lease_freed_while_up,
        ..CellReport::default()
    };
    if unaccepted {
        let workers: Vec<_> = cluster.workers.iter().map(|w| w.sip_addr()).collect();
        let silence =
            !new_call::reached_another_worker(cluster.fh.sip_entries(), &workers, primary_addr);
        cell.new_call_departure = new_call::difference(&cell.observed, "alice", silence);
    }
    let unserved = cut.is_some_and(|c| service_deadline::may_expire_in(c.incident));
    cell.deadline_in_the_takeover = (unserved && struck.is_some())
        .then(|| service_deadline::first_expired(shape, &cluster, primary_addr, struck_ms))
        .flatten();
    let fails_fast = unaccepted && cell.new_call_departure.is_none();
    if report {
        cell.entries = cluster.fh.sip_entries();
    }
    cell.met_by_the_exit = met_by_the_exit(&cluster, primary_addr, &aftermath);
    for pass in turn_points.all_bound_passes() {
        cell.passed_on(pass.node);
    }
    if cut.is_none() {
        let primary = (placement.primary.as_str(), primary_addr);
        measure_uncut(&mut cell, &cluster, (&call_ref, &turns), primary, placed_ms);
    }
    cluster.fh.fired_rows().into_iter().for_each(|fired| cell.fire(fired.row));
    let promised_nothing = quiet::is_promised_nothing(shape, cut.map(|c| c.incident), &cell);
    let left = || taken::left_unanswered(&cluster, struck_ms);
    let given_up = || unanswered(&parties.given_up(), fails_fast);
    let mut failures = Vec::from_iter(if promised_nothing { left() } else { given_up() });
    match (cut, struck) {
        (Some(cut), Some(strike)) => {
            let dead = aftermath.dead_turns().unwrap_or(&turns);
            cell.end_lost = cut.incident.kills_the_primary()
                && (end_known::last_write_unapplied(dead)
                    || a_bye_died_with(&cluster, primary_addr, struck_ms));
            let facts = cut_facts(&cluster, &placement, cut, &turns, dead);
            let (lapsed, struck_at) = (lease_freed_while_up > 0, (primary_addr, struck_ms));
            let unknown = no_copy_knows_the_end(&cluster, cut, cell.tier, dead, struck_at, lapsed);
            if unknown {
                cluster.fh.lost_a_call_no_copy_knows_ended();
            }
            if !verdict.is_success() {
                match outcome_row(strike, level, &facts, &verdict, &obs) {
                    Some(row) => cell.fire(row),
                    None if fails_fast || promised_nothing => {}
                    None if unaccepted => failures.push(format!(
                        "the parties failed: {}",
                        cell.new_call_departure.as_deref().unwrap_or_default()
                    )),
                    None => {
                        failures.push(format!("the parties failed: {verdict:?} {:?}", ctx.notes()))
                    }
                }
            }
            if obs.with_snapshot(StateInner::goal_dropped) {
                if let Some(row) = goal_drop_row(strike, level) {
                    cell.fire(row);
                }
            }
            match cdr_row(strike, level, cdrs.len()) {
                Ok(Some(row)) => cell.fire(row),
                Ok(None) => {}
                Err(()) if fails_fast && cdrs.is_empty() => {}
                Err(()) => failures.push(format!("the call left {} CDRs", cdrs.len())),
            }
        }
        _ if !verdict.is_success() => {
            failures.push(format!("the parties failed: {verdict:?} {:?}", ctx.notes()))
        }
        _ if cdrs.len() != 1 => failures.push(format!("the call left {} CDRs", cdrs.len())),
        _ => {}
    }
    let every_cdr: Vec<_> = cluster.nodes().iter().flat_map(|n| n.cdr_records()).collect();
    cell.evidence = ended_on_evidence(&every_cdr);
    *measured.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = cell.clone();
    if let Some(why) = failures.first() {
        panic!("[{name}] {why}");
    }
    assert_eq!(
        call::call_ref_primary(&call_ref),
        Some(placement.primary.as_str()),
        "[{name}] the call landed off its placement"
    );
    crate::assert_call_fully_released(&cluster.nodes(), &call_ref).await;
    let held = cluster.limiter.stats().current_total;
    assert_eq!(held, 0, "[{name}] the limiter still holds {held} set(s) of the call");
    check_every_cdr(name, shape, &cdrs);
    hold_the_guaranteed_tier(name, &cell, struck, level);
    cluster.fh.tear_down().await;
    turns
}

/// The cluster of a cell named `name` at the sync `level`, as `cut` needs it:
/// with no backup for an unbacked kill, behind two proxies for proxies that
/// disagree, every party's flow but the caller's through the second.
async fn start_cluster(
    shape: &dyn SweepShape,
    name: &str,
    cut: Option<Cut>,
    level: SyncLevel,
) -> Cluster {
    let recipe = shape.recipe();
    if let Some(transport) = shape.connections() {
        let parties = [ALICE, parties::BOB, parties::BOB2, parties::CHARLIE, parties::MEDIA];
        return Cluster::start_over_at(transport, name, &recipe, &parties, level).await;
    }
    match cut.map(|c| c.incident) {
        Some(Incident::UnbackedKilled) => Cluster::start_at(name, &unbacked(recipe), level).await,
        Some(Incident::ProxiesDisagree) => {
            Cluster::start_behind_two_proxies(name, &recipe, level, &parties::callee_side()).await
        }
        _ => Cluster::start_at(name, &recipe, level).await,
    }
}

/// `recipe` with every backup refusing every replica: each call has no backup.
fn unbacked(mut recipe: ClusterRecipe) -> ClusterRecipe {
    recipe.replica.backup.calls = Some(0);
    recipe
}

/// The shape's check of each CDR the call left. Panics on the first wrong.
fn check_every_cdr(name: &str, shape: &dyn SweepShape, cdrs: &[CdrRecord]) {
    for cdr in cdrs {
        if let Err(why) = shape.check_cdr(cdr) {
            panic!("[{name}] a CDR is wrong: {why}");
        }
    }
}

/// A Guaranteed cell fires no row but the goal drop a service deadline in
/// the takeover owes, and the evidence rule ends none of its calls. Panics
/// on either. A call never accepted at the strike that failed fast
/// ([`new_call`]) is judged by that rule alone: the rows its fast failure
/// fires are not failures.
fn hold_the_guaranteed_tier(
    name: &str,
    cell: &CellReport,
    struck: Option<Strike>,
    level: SyncLevel,
) {
    if cell.tier != Some(Tier::Guaranteed) {
        return;
    }
    let failed_fast = cell.unaccepted && cell.new_call_departure.is_none();
    let owed_end = struck
        .filter(|_| cell.deadline_in_the_takeover.is_some())
        .and_then(|strike| goal_drop_row(strike, level))
        .map(|row| row.id);
    let owed = |id: &&str| failed_fast || Some(*id) == owed_end;
    let fired: Vec<_> = cell.fired.iter().copied().filter(|id| !owed(id)).collect();
    if !fired.is_empty() || cell.evidence {
        let evidence = if cell.evidence { "; the evidence rule ended a call" } else { "" };
        panic!("[{name}] guaranteed tier: rows fired: {}{evidence}", fired.join(", "));
    }
}

/// Whether the backup held the write of `turn` and its effects had left when it
/// was cut at `point`, `None` in a silence, which follows both. The turn's
/// release says in which order it reached the two: the write applied first
/// under `applied` with no cap hit, else the effects gone first.
fn held_and_left(turn: Option<&Turn>, point: Option<TurnPoint>) -> bool {
    match point {
        None => true,
        Some(TurnPoint::Logged) => false,
        Some(TurnPoint::Left) => turn.is_some_and(|t| t.released == Some(Released::Applied)),
        Some(TurnPoint::Applied) => turn.is_some_and(|t| t.released.is_some()),
    }
}

/// What the cell measured of its cut turn, read by the outcome rows. `dead`
/// is the dead primary's turns: `turns`, or those as they stood when the
/// primary restarted.
fn cut_facts(
    cluster: &Cluster,
    placement: &Placement,
    cut: Cut,
    turns: &[Turn],
    dead: &[Turn],
) -> CutFacts {
    let (turn, point) = match cut.at {
        At::Turn(at) => (turns.get(at.turn - 1), Some(at.point)),
        At::Silent(_) | At::Exit(_) => (None, None),
    };
    let held_and_left = held_and_left(turn, point);
    let held = held_and_left || point == Some(TurnPoint::Applied);
    let capture = CaptureIndex::new(cluster.fh.sip_entries());
    let living: Vec<_> = cluster
        .workers
        .iter()
        .filter(|w| w.ordinal() != placement.primary)
        .map(|w| w.sip_addr())
        .collect();
    CutFacts {
        held_and_left,
        held,
        on_request: turn.is_none_or(|t| t.on_request),
        on_answer: turn.is_some_and(|t| t.on_answer),
        unapplied_call_out_left: dead
            .iter()
            .any(|t| t.called_out && t.released.is_some() && !t.applied),
        living_answered: super::answered::living_workers_answered(
            &capture,
            &living,
            cluster.node(&placement.primary).sip_addr(),
        ),
    }
}

/// Now, on the clock the recorded messages are stamped with.
fn now_ms(cluster: &Cluster) -> u64 {
    u64::try_from(cluster.fh.now_ms()).unwrap_or(0)
}

/// The CDRs every node wrote for `call_ref`.
fn cdrs_of(cluster: &Cluster, call_ref: &str) -> Vec<CdrRecord> {
    cluster
        .nodes()
        .iter()
        .flat_map(|n| n.cdr_records())
        .filter(|r| r.call_ref == call_ref)
        .collect()
}

/// Whether no surviving copy knows the call `cut` struck ended
/// ([`end_known::no_copy_knows_the_end`]), its dead primary's turns `dead`, the
/// primary at `struck.0` struck after the datagram sent at `struck.1`.
fn no_copy_knows_the_end(
    cluster: &Cluster,
    cut: Cut,
    tier: Option<Tier>,
    dead: &[Turn],
    struck: (SocketAddr, u64),
    lapsed_while_up: bool,
) -> bool {
    end_known::no_copy_knows_the_end(&Survival {
        incident: cut.incident,
        tier,
        dead,
        a_survivor_saw_the_end: a_survivor_saw_the_end(cluster, struck.0, struck.1),
        lapsed_while_up,
    })
}

/// Whether a worker other than the primary at `primary_addr`, a rebooted
/// primary at its new address included, sent a message that ends the call
/// after the strike, the last datagram before it sent at `struck_ms`: a BYE
/// or a CANCEL, a 2xx to one, or a final of 300 or more to an INVITE but a
/// 481. Such a survivor knows the call ended; one that answers the call's
/// end 481 does not.
fn a_survivor_saw_the_end(cluster: &Cluster, primary_addr: SocketAddr, struck_ms: u64) -> bool {
    let living: Vec<_> =
        cluster.workers.iter().map(|w| w.sip_addr()).filter(|a| *a != primary_addr).collect();
    let capture = CaptureIndex::new(cluster.fh.sip_entries());
    let saw = capture.iter().any(|(_, e, m)| {
        let ending = matches!(m.cseq_method, Method::Bye | Method::Cancel);
        let ends = match m.status() {
            None => ending,
            Some(status) if ending => (200..300).contains(&status),
            Some(status) => m.cseq_method == Method::Invite && status >= 300 && status != 481,
        };
        e.sent_ms > struck_ms && living.contains(&e.from) && ends
    });
    saw
}

/// Whether a BYE sent to the primary at `primary_addr` from the strike on,
/// the last datagram before it sent at `struck_ms` (one in flight at the
/// strike included), was never delivered: the BYE died with the primary,
/// unread by any survivor.
fn a_bye_died_with(cluster: &Cluster, primary_addr: SocketAddr, struck_ms: u64) -> bool {
    let capture = CaptureIndex::new(cluster.fh.sip_entries());
    let died = capture.iter().any(|(_, e, m)| {
        let bye = m.status().is_none() && m.cseq_method == Method::Bye;
        bye && e.to == primary_addr && e.sent_ms >= struck_ms && !e.delivered
    });
    died
}

/// What a party gave up at 64·T1 (R3: every request reaching a live worker
/// draws its final, every final it owes an ACK draws one), `None` when
/// nothing. A new call that `fails_fast` may meet silence (R6): its caller's
/// out-of-dialog INVITE may go unanswered.
fn unanswered(given_up: &[(String, GivenUp)], fails_fast: bool) -> Option<String> {
    let excused = |g: &GivenUp| {
        fails_fast
            && matches!(g, GivenUp::Request { method, out_of_dialog: true } if method == "INVITE")
    };
    let (party, given_up) = given_up.iter().find(|(_, g)| !excused(g))?;
    Some(format!("R3: {party} gave up: {given_up}"))
}

/// The call the cell placed: the first that took a turn.
fn first_call(cluster: &Cluster, name: &str) -> String {
    cluster
        .fh
        .turn_points()
        .first_call()
        .map(|(call_ref, _)| call_ref)
        .unwrap_or_else(|| panic!("[{name}] no call took a turn"))
}

/// Befall the call's owners with `cut`'s incident while `held`, if a turn runs,
/// stands at its turn point, and strike it on the harness. A node the incident
/// kills stays frozen there; any other goes on. Returns the strike.
fn strike(
    cluster: &mut Cluster,
    placement: &Placement,
    cut: Cut,
    held: Option<HeldTurn>,
) -> Strike {
    let strike = strike_of(cluster, held.as_ref(), cut);
    cluster.fh.strike(strike);
    let victim = match cut.incident {
        Incident::PrimaryKilled | Incident::UnbackedKilled => {
            cluster.kill(&placement.primary, &placement.backup);
            Some(placement.primary.as_str())
        }
        Incident::PrimaryRebooted => {
            cluster.kill_and_depart(&placement.primary);
            Some(placement.primary.as_str())
        }
        Incident::PrimaryKilledUnannounced => {
            cluster.kill_unannounced(&placement.primary);
            Some(placement.primary.as_str())
        }
        Incident::PrimaryRestarted => {
            cluster.kill_unannounced(&placement.primary);
            Some(placement.primary.as_str())
        }
        Incident::PrimaryVanished => {
            cluster.vanish(placement);
            Some(placement.primary.as_str())
        }
        Incident::LinkReset => {
            cluster
                .fh
                .reset_link(cluster.node(&placement.primary).sip_addr(), cluster.proxy.addr());
            None
        }
        Incident::StalledKilled => {
            cluster.fh.stall(&placement.primary, &placement.backup);
            None
        }
        Incident::BackupKilled => {
            cluster.kill(&placement.backup, &placement.primary);
            Some(placement.backup.as_str())
        }
        Incident::Split | Incident::SplitHealed => {
            cluster.split(placement);
            None
        }
        Incident::ReplicationCut | Incident::ReplicationCutHealed => {
            cluster.fh.partition(&placement.primary, &placement.backup);
            None
        }
        Incident::ProxiesDisagree => {
            cluster.misread(&placement.primary);
            None
        }
        Incident::PrimaryStopped | Incident::PrimaryStoppedAtOnce => None,
    };
    if let Some(held) = held.filter(|held| victim != Some(held.node.as_str())) {
        held.release();
    }
    strike
}

/// The strike of `cut`: inside the replication window, but for a kill of the
/// primary, announced or not, at an applied sub-point past which the primary
/// wrote no later turn, or in a silence with every write applied: the backup
/// then holds everything the dead primary did.
fn strike_of(cluster: &Cluster, held: Option<&HeldTurn>, cut: Cut) -> Strike {
    let points = cluster.fh.turn_points();
    let all_applied = match (cut.at, held) {
        (At::Turn(at), Some(held)) => {
            let turns = points.turns(&held.call_ref);
            at.point == TurnPoint::Applied && !turns.iter().skip(at.turn).any(|t| t.wrote)
        }
        _ => points.first_call().is_some_and(|(_, t)| t.iter().all(|t| !t.wrote || t.applied)),
    };
    let in_window = !(cut.incident.kills_the_primary() && all_applied);
    Strike::Incident { incident: cut.incident, in_window }
}

/// The first outcome row `strike` opens at `level` that accepts the parties'
/// failed `verdict`.
fn outcome_row(
    strike: Strike,
    level: SyncLevel,
    facts: &CutFacts,
    verdict: &ScenarioVerdict,
    obs: &ObservedState,
) -> Option<&'static Row> {
    windows::opened_by(strike, level).find(|row| match row.kind {
        Kind::Outcome(accepts) => accepts(facts, verdict, obs),
        _ => false,
    })
}

/// The row `strike` opens at `level` that accepts `n` CDRs beyond the
/// incident's own count, or `None` when no row is needed; `Err` when no row
/// accepts them.
fn cdr_row(strike: Strike, level: SyncLevel, n: usize) -> Result<Option<&'static Row>, ()> {
    let own = strike.incident().map_or(1..=1, Incident::cdrs);
    if own.contains(&n) {
        return Ok(None);
    }
    let row = windows::opened_by(strike, level).find(|row| match row.kind {
        Kind::Cdr { min, max } => (min..=max).contains(&n),
        _ => false,
    });
    row.map(Some).ok_or(())
}

/// The row of a goal dropped on a clean end `strike` opens at `level`.
fn goal_drop_row(strike: Strike, level: SyncLevel) -> Option<&'static Row> {
    windows::opened_by(strike, level).find(|row| matches!(row.kind, Kind::GoalDrop))
}

/// Whether the evidence rule ended a call one of `cdrs` records, the cell's
/// or another its cluster held (ADR-0055 §4): it notes `evidence` as the
/// reason of the ending it began.
fn ended_on_evidence(cdrs: &[CdrRecord]) -> bool {
    cdrs.iter().flat_map(|c| &c.events).any(|e| e.reason.as_deref() == Some("evidence"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cdrs(incident: Incident, n: usize) -> Result<Option<&'static str>, ()> {
        cdr_row(Strike::from(incident), SyncLevel::Applied, n).map(|r| r.map(|r| r.id))
    }

    /// A split that heals leaves its call one CDR or two, never none; only a
    /// split that never heals may lose it.
    #[test]
    fn a_healed_split_leaves_one_cdr_or_two() {
        assert!(cdrs(Incident::SplitHealed, 0).is_err());
        assert_eq!(cdrs(Incident::SplitHealed, 1), Ok(None));
        assert_eq!(cdrs(Incident::SplitHealed, 2), Ok(Some("W-cdr-two")));
        assert_eq!(cdrs(Incident::Split, 0), Ok(Some("W-cdr-split")));
    }

    /// A request or final a party gave up fails the cell; a new call that
    /// fails fast may leave its caller's INVITE unanswered (R6), never a
    /// request in its dialog.
    #[test]
    fn a_given_up_exchange_fails_the_cell_unless_a_new_call_fails_fast() {
        let request = |method: &str, out_of_dialog| {
            ("alice".to_string(), GivenUp::Request { method: method.to_string(), out_of_dialog })
        };
        let invite = [request("INVITE", true)];
        assert_eq!(unanswered(&invite, true), None);
        assert_eq!(
            unanswered(&invite, false).as_deref(),
            Some("R3: alice gave up: an out-of-dialog INVITE drew no final")
        );
        let bye = [request("INVITE", true), request("BYE", false)];
        assert_eq!(
            unanswered(&bye, true).as_deref(),
            Some("R3: alice gave up: a BYE drew no final")
        );
        let ack = [("bob".to_string(), GivenUp::Final { status: 200 })];
        assert_eq!(
            unanswered(&ack, true).as_deref(),
            Some("R3: bob gave up: a 200 to an INVITE drew no ACK")
        );
        assert_eq!(unanswered(&[], false), None);
    }

    /// A killed primary may leave two CDRs without a row (ADR-0055 §5); a
    /// killed backup leaves one.
    #[test]
    fn a_killed_primary_may_leave_two_cdrs_of_its_own() {
        assert_eq!(cdrs(Incident::PrimaryKilled, 2), Ok(None));
        assert!(cdrs(Incident::PrimaryKilled, 0).is_err());
        assert!(cdrs(Incident::BackupKilled, 2).is_err());
    }
}
