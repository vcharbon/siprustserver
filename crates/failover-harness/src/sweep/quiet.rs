//! The quiet sweep (ADR-0089): every shape is cut in its silences. A call is
//! quiet at an incident when no message of it was on any hop for as long before
//! and after as `Around` tells of that incident. Each silence of the uncut call
//! is cut at each of `BEFORE_THE_NEXT` ahead of the message that ends it, on both
//! sides of the silence asked for after the incident, and, when the primary
//! ends it by a turn of its own (a timer, a backend's answer), at that turn's
//! sub-points.
//!
//! A cell is named `<shape>/quiet/<incident>/<cut point>`. It is held to the
//! uncut run as a turn-point cell is and, when it was quiet by its own record,
//! to what its incident may delay (`late_by`); only then does it count as
//! Guaranteed.
//!
//! A shape is cut again with its parties and its legs on connections
//! ([`stream_quiet_sweep`]), its cells named `<shape>-over-<transport>/quiet/…`.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use b2bua::cdr::CdrRecord;
use b2bua::repl::{PullerConfig, SyncLevel, WritePath};
use scenario_harness::actor::ActorScenario;
use scenario_harness::realcall::CallEnv;
use sip_message::Transport;
use sip_net::link::LinkLimits;
use sip_net::stream::StreamLimits;
use sip_net_testkit::RecordedSipEntry;
use sip_retransmit::{Class, Schedule};

use super::aftermath::{probe_reads_dead_after, READY_POLL, REBOOT_AFTER};
use super::around::Around;
use super::at::{At, SilentAt};
use super::on_connections::{Front, Lost, OnConnections};
use super::stopping;
use super::uncut::{self, Late};
use super::{in_cell, panic_text, run_cell, uncut_finding};
use super::{Baseline, CellReport, Cut, Incident, Ran, Ratchet, ServiceDeadline, SweepShape};
use crate::cluster::ClusterRecipe;
use crate::harness::connections::UNACKNOWLEDGED;
use crate::turn_points::{Turn, TurnAt, TurnPoint};
use crate::windows::Tier;
use crate::FailoverHarness;

/// How long before the message that ends a silence the incident strikes: as it
/// leaves; while the backup still reads the primary's last frame as life; and
/// about when a proxy nobody told reads the primary dead.
const BEFORE_THE_NEXT: [Duration; 3] =
    [Duration::from_millis(1), Duration::from_millis(700), Duration::from_millis(3_500)];

/// The sync level the sweep runs at: a quiet call is promised nothing at `off`.
const LEVEL: SyncLevel = SyncLevel::Applied;

/// How long a message may wait for a primary that stops on purpose to be gone.
const STOPPED_WITHIN: Duration = Duration::from_millis(500);

/// How long the parties pause at least: past every [`BEFORE_THE_NEXT`] and the
/// silence ahead of it.
pub(super) const PAUSE: Duration = Duration::from_secs(10);

/// A time with no message of the call on any hop, in ms from its placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Silence {
    pub from_ms: u64,
    pub until_ms: u64,
    /// The primary's turn that ended it, numbered from 1; `None` when a party's
    /// message did.
    pub turn: Option<usize>,
}

/// The silences of a call placed at `placed_ms` and served by `primary`, one per
/// pair of messages of `entries` at least the sync cap apart, in order.
/// `turn_before` names the primary's last turn started before a place in the
/// order of the recorded messages.
pub(super) fn silences(
    entries: &[RecordedSipEntry],
    placed_ms: u64,
    primary: SocketAddr,
    turn_before: impl Fn(u64) -> Option<usize>,
) -> Vec<Silence> {
    let mut entries: Vec<&RecordedSipEntry> = entries.iter().collect();
    entries.sort_unstable_by_key(|e| (e.sent_ms, e.seq));
    let mut found = Vec::new();
    let mut heard: Option<u64> = None;
    for e in entries {
        if let Some(from) = heard.filter(|from| e.sent_ms.saturating_sub(*from) >= sync_cap_ms()) {
            found.push(Silence {
                from_ms: from.saturating_sub(placed_ms),
                until_ms: e.sent_ms.saturating_sub(placed_ms),
                turn: (e.from == primary).then(|| turn_before(e.seq)).flatten(),
            });
        }
        heard = Some(heard.map_or(over(e), |h| h.max(over(e))));
    }
    found
}

/// How long the call had been silent at `now_ms`, `entries` its messages: not at
/// all while one is on its way.
pub(super) fn silent_for(entries: &[RecordedSipEntry], now_ms: u64) -> Duration {
    if entries.iter().any(|e| e.received_ms.is_none()) {
        return Duration::ZERO;
    }
    Duration::from_millis(now_ms.saturating_sub(over_ms(entries)))
}

/// Whether `node` read one of `entries` as it asked for no more, which was seen at
/// `asked_ms`: one hop, and one look, after it did.
pub(super) fn is_read_about(node: SocketAddr, entries: &[RecordedSipEntry], asked_ms: u64) -> bool {
    let about = asked_ms.saturating_sub(2)..=asked_ms;
    let is_read = |e: &RecordedSipEntry| e.received_ms.is_some_and(|at| about.contains(&at));
    entries.iter().any(|e| e.to == node && is_read(e))
}

/// How long after `struck` the first message of `entries` was sent past the last of then: the
/// instant in ms, and the capture place of that one.
pub(super) fn next_after(
    entries: &[RecordedSipEntry],
    (struck_ms, last): (u64, Option<u64>),
) -> Option<Duration> {
    let later = entries.iter().filter(|e| Some(e.seq) > last);
    let next_ms = later.map(|e| e.sent_ms).min()?;
    Some(Duration::from_millis(next_ms.saturating_sub(struck_ms)))
}

/// When the last of `entries` was over.
pub(super) fn over_ms(entries: &[RecordedSipEntry]) -> u64 {
    entries.iter().map(over).max().unwrap_or(0)
}

/// When `e` left the wire.
fn over(e: &RecordedSipEntry) -> u64 {
    e.received_ms.unwrap_or(e.sent_ms).max(e.sent_ms)
}

fn sync_cap_ms() -> u64 {
    u64::try_from(WritePath::default().sync_cap.as_millis()).unwrap_or(u64::MAX)
}

/// A cut point, and who ends the silence it stands in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Point {
    pub at: At,
    /// The primary ends it, by a turn of its own; else a party's message.
    pub own: bool,
}

/// The cut points of `silences` by `incident`, in a call of `turns`: each instant at least
/// the sync cap into its silence, and the sub-points of the turn that ended it.
fn cut_points(incident: Incident, silences: &[Silence], turns: &[Turn]) -> Vec<Point> {
    let cuts = Around::of(incident).cuts(&BEFORE_THE_NEXT);
    let mut points = Vec::new();
    for (i, silence) in silences.iter().enumerate() {
        let ender = silence.turn.and_then(|turn| Some((turn, turns.get(turn - 1)?)));
        let own = ender.is_some();
        for &before_the_next in &cuts {
            let after_placement =
                Duration::from_millis(silence.until_ms).saturating_sub(before_the_next);
            if after_placement >= Duration::from_millis(silence.from_ms + sync_cap_ms()) {
                let at = SilentAt { silence: i + 1, before_the_next, after_placement }.into();
                points.push(Point { at, own });
            }
        }
        if let Some((turn, t)) = ender {
            let at = |&point| Point { at: At::Turn(TurnAt { turn, point }), own };
            points.extend(t.points().iter().map(at));
        }
    }
    points
}

/// The hops a survivor's message takes beyond the uncut one's.
const HOPS: Duration = Duration::from_millis(5);

/// How much later than uncut a party of a quiet call may be delivered a
/// message, `incident` striking at `point` and the service the call waits on
/// answering `answers_after` it is asked. A loss that leaves the primary up
/// delays nothing.
///
/// - A party's message is served at once, but after a kill the proxy is not
///   told of: sent while the proxy still reads the primary alive it is lost,
///   and served by its sender's first repeat past the verdict (RFC 3261
///   §17.1.2.2, and §13.3.1.4 for a 2xx).
/// - What the primary owed by itself, its survivor owes from the takeover: a
///   final the backup held a copy of at its first repeat (§17.2.1), else what
///   the service answers when asked again, by a restarted primary once more.
fn late_by(incident: Incident, point: Point, answers_after: Duration) -> Duration {
    if !incident.kills_the_primary() {
        return Duration::ZERO;
    }
    let unnoticed = match incident {
        Incident::PrimaryKilledUnannounced => probe_reads_dead_after(),
        _ => Duration::ZERO,
    };
    let repeats = Schedule::rfc(Class::NonInviteClient);
    let sent = match point.at {
        At::Silent(at) => at.before_the_next,
        At::Exit(_) => Duration::ZERO,
        At::Turn(_) => Duration::ZERO,
    };
    if !point.own {
        let since_sent = unnoticed.saturating_sub(sent);
        let rung = |n| repeats.elapsed_at(n);
        return (0..).map(rung).find(|after| *after >= since_sent).unwrap_or_default();
    }
    if matches!(point.at, At::Turn(TurnAt { point: TurnPoint::Applied, .. })) {
        return unnoticed + repeats.elapsed_at(1) + HOPS;
    }
    let taken_back = match incident {
        Incident::PrimaryRebooted => REBOOT_AFTER + READY_POLL,
        _ => Duration::ZERO,
    };
    unnoticed + taken_back + answers_after.saturating_sub(sent) + HOPS
}

/// [`late_by`] for a shape on connections, where nobody sends a message twice.
///
/// - A party's message waits until the proxy gives the primary up, then until the backup
///   confirms its death: at once where its machine refuses, else the longest silence of
///   the replication and one connect nobody answers.
/// - What the primary owed by itself waits for the probe's verdict, as over UDP, then as
///   long for the confirmation, and leaves with the takeover.
/// - After a planned move of an address the worker knows where it is. After a crash one
///   dial from the proxy that lost it may go unanswered first.
fn late_on_connections_by(incident: Incident, point: Point, answers_after: Duration) -> Duration {
    if incident.is_planned() {
        return STOPPED_WITHIN;
    }
    let limits = LinkLimits::DEFAULT;
    if incident.strikes_a_proxy() {
        let is_told = matches!(incident, Incident::ProxyStopped | Incident::AddressMoved);
        let dial = StreamLimits::default().connect_within;
        return HOPS + if is_told { Duration::ZERO } else { dial };
    }
    let reopened = limits.reopened_after + HOPS;
    if !incident.kills_the_primary() {
        return reopened;
    }
    let replication = PullerConfig::default();
    let unanswered = match incident {
        Incident::PrimaryVanished => Duration::from_millis(replication.connect_timeout_ms),
        _ => Duration::ZERO,
    };
    if point.own {
        let applied = matches!(point.at, At::Turn(TurnAt { point: TurnPoint::Applied, .. }));
        let asked_again = if applied { Duration::ZERO } else { answers_after };
        return probe_reads_dead_after() + unanswered + asked_again + HOPS;
    }
    let confirmed = match incident {
        Incident::PrimaryVanished => {
            let silence = Duration::from_millis(replication.idle_timeout_ms) + unanswered;
            UNACKNOWLEDGED.max(silence)
        }
        _ => limits.connect_within,
    };
    confirmed + reopened
}

/// What `turns` turns of `shape` wait for its backup, one round trip of the
/// replication fabric each: a survivor that has none left is that much faster.
fn spared(shape: &dyn SweepShape, turns: usize) -> Duration {
    let round_trip = Duration::from_millis(2 * (1 + shape.replication_delay_ms()));
    round_trip.saturating_mul(u32::try_from(turns).unwrap_or(u32::MAX))
}

/// The finding of a cell whose messages were as late as `late` tells: one past
/// `bound`, or early by more than `spared`.
fn untimely(
    name: &str,
    late: &[(String, Late)],
    bound: Duration,
    spared: Duration,
) -> Option<String> {
    let ms = |d: Duration| Late::try_from(d.as_millis()).unwrap_or(Late::MAX);
    let within = -ms(spared)..=ms(bound);
    let (what, late) = late.iter().find(|(_, late)| !within.contains(late))?;
    Some(format!("[{name}] {what} is {late} ms late, not within {within:?}"))
}

/// A shape, its parties pausing this long between their acts.
pub(super) struct Paused<'a>(pub &'a dyn SweepShape, pub Duration);

impl SweepShape for Paused<'_> {
    fn id(&self) -> &'static str {
        self.0.id()
    }

    fn connections(&self) -> Option<Transport> {
        self.0.connections()
    }

    fn front(&self) -> Front {
        self.0.front()
    }

    fn recipe(&self) -> ClusterRecipe {
        self.0.recipe()
    }

    fn scenario(&self) -> Box<dyn ActorScenario> {
        self.0.scenario()
    }

    fn shared_callees(&self) -> Vec<(&'static str, &'static str)> {
        self.0.shared_callees()
    }

    fn call_env(&self, env: &mut CallEnv<'_>) {
        self.0.call_env(env);
        let pause = self.1;
        env.ring_delay = pause;
        env.talk_time = pause;
        env.reinvite_gap = pause;
        env.options_cadence = pause;
        env.options_hold = 2 * pause;
        env.long_hold = env.long_hold.max(2 * pause);
    }

    fn replication_delay_ms(&self) -> u64 {
        self.0.replication_delay_ms()
    }

    fn service_deadlines(&self) -> Vec<ServiceDeadline> {
        self.0.service_deadlines()
    }

    fn service_answers_after(&self) -> Duration {
        self.0.service_answers_after()
    }

    fn splits_unhealed(&self) -> bool {
        self.0.splits_unhealed()
    }

    fn check_cdr(&self, cdr: &CdrRecord) -> Result<(), String> {
        self.0.check_cdr(cdr)
    }
}

/// `shape` paced for its silences, its uncut run, and where `incident` cuts it. Panics on
/// a shape with no silence to cut.
fn paced(shape: &dyn SweepShape, incident: Incident) -> (Paused<'_>, Baseline, Vec<Point>) {
    let paused = Paused(shape, Around::of(incident).pause(PAUSE));
    let uncut = super::baseline(&paused, LEVEL);
    let mut points = cut_points(incident, &uncut.silences, &uncut.turns);
    assert!(!points.is_empty(), "{}: no silence to cut, so nothing is tested", shape.id());
    stopping::cut_amid_messages(incident, &uncut, &mut points);
    (paused, uncut, points)
}

/// Run `shape` cut at `point` by `incident` and judge it against `uncut`, as the cell of
/// `prefix` there; `report` keeps its unified report.
pub(super) fn run_point(
    shape: &Paused<'_>,
    uncut: &Baseline,
    incident: Incident,
    point: Point,
    (prefix, report): (&str, bool),
) -> Ran {
    let cut = Cut { at: point.at, incident };
    let name = format!("{prefix}{}", cut.at.label());
    let answers_after = shape.service_answers_after();
    let bound = match shape.connections() {
        Some(_) => late_on_connections_by(incident, point, answers_after),
        None => late_by(incident, point, answers_after),
    };
    let sink = Mutex::default();
    let outcome = in_cell(&name, || run_cell(shape, &name, Some(cut), LEVEL, report, None, &sink));
    let measured = sink.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
    let late = uncut::lateness(&uncut.observed, &measured.observed);
    let extremes = (late.iter().map(|l| l.1).min(), late.iter().map(|l| l.1).max());
    eprintln!("[{name}] silent for {:?}, late by {extremes:?} ms", measured.silent_for);
    let is_timed = incident.is_planned() || is_quiet(incident, &measured);
    let timed = if is_timed { &late[..] } else { &[] };
    let failure = match outcome {
        Err(payload) => Some(panic_text(payload.as_ref())),
        Ok(_) if is_timed && measured.excused => {
            Some(format!("[{name}] quiet, and excused a message lost with its connection"))
        }
        Ok(_) if is_promised_nothing(shape, Some(incident), &measured) => None,
        Ok(_) => uncut_finding(&name, incident, &uncut.observed, &measured)
            .or_else(|| untimely(&name, timed, bound, spared(shape, uncut.turns.len()))),
    };
    Ran { name, at: cut.at, measured, window: Default::default(), failure }
}

/// The prefix of the cells of one test of `lane`.
pub(super) fn prefix(shape: &dyn SweepShape, lane: &str, incident: Incident) -> String {
    let over = |over: Transport| format!("-over-{}", over.in_via().to_ascii_lowercase());
    let over = shape.connections().map(over).unwrap_or_default();
    format!("{}{over}{}/{lane}/{}/", shape.id(), shape.front().label(), incident.label())
}

/// Cut `shape` by `incident` in every silence of its baseline and hold the
/// failing cells and the count of the quiet Guaranteed ones to `ratchet`. Panics
/// on a shape with no silence to cut.
pub fn quiet_sweep(shape: &dyn SweepShape, incident: Incident, ratchet: &Ratchet) {
    let (paused, uncut, points) = paced(shape, incident);
    let prefix = prefix(shape, "quiet", incident);
    let run = |point| run_point(&paused, &uncut, incident, point, (&prefix, false));
    let ran: Vec<Ran> = points.into_iter().map(run).collect();
    let is_promised = |r: &&Ran| {
        let is_guaranteed = r.measured.tier == Some(Tier::Guaranteed);
        is_guaranteed && (incident.is_planned() || is_quiet(incident, &r.measured))
    };
    let guaranteed = ran.iter().filter(is_promised).count();
    eprintln!("{prefix}: {} cells, {guaranteed} quiet and guaranteed", ran.len());
    super::report::write(&prefix, &ran, 0);
    stopping::assert_met(&prefix, incident, &ran);
    let is_of_proxies = shape.front() != Front::OneProxy;
    let is_held = guaranteed > 0 || !is_of_proxies || ratchet.states_none(&prefix);
    assert!(is_held, "{prefix}: no cell is quiet, nothing is held: record `guaranteed {prefix} 0`");
    ratchet.hold(&prefix, &ran, guaranteed, &[]);
    let written_first = ran.iter().filter(is_promised).filter(|r| r.measured.written_first).count();
    ratchet.hold(&format!("{prefix}written-first/"), &[], written_first, &[]);
}

/// [`quiet_sweep`] of `shape`, its parties and its legs over `transport`.
pub fn stream_quiet_sweep(
    shape: &dyn SweepShape,
    transport: Transport,
    incident: Incident,
    ratchet: &Ratchet,
) {
    quiet_sweep(&OnConnections { shape, transport, front: Front::OneProxy }, incident, ratchet);
}

/// [`quiet_sweep`] of `shape` over `transport` behind two proxies, `incident` befalling the
/// one that holds the address of the side `lost`.
pub fn proxy_quiet_sweep(
    shape: &dyn SweepShape,
    (transport, lost): (Transport, Lost),
    incident: Incident,
    ratchet: &Ratchet,
) {
    let front = Front::TwoProxies(lost);
    quiet_sweep(&OnConnections { shape, transport, front }, incident, ratchet);
}

/// [`replay`] of a cell of [`stream_quiet_sweep`], or of [`proxy_quiet_sweep`] by `front`.
pub fn replay_over(
    shape: &dyn SweepShape,
    (transport, front): (Transport, Front),
    incident: Incident,
    cut: &str,
) {
    replay(&OnConnections { shape, transport, front }, incident, cut);
}

/// Run the one quiet cell of `shape` whose name ends in `cut`, as `q2-700ms`,
/// its unified report kept under `target/seq-reports/`: the reproduction of a
/// failing cell. Panics on any finding, and on a cut point the shape has not.
pub fn replay(shape: &dyn SweepShape, incident: Incident, cut: &str) {
    let (paused, uncut, points) = paced(shape, incident);
    let labels: Vec<String> = points.iter().map(|p| p.at.label()).collect();
    let named = points.into_iter().find(|p| p.at.label() == cut);
    let prefix = prefix(shape, "quiet", incident);
    let point = named.unwrap_or_else(|| panic!("{}: {cut} is none of {labels:?}", shape.id()));
    if let Some(finding) = run_point(&paused, &uncut, incident, point, (&prefix, true)).failure {
        panic!("{finding}");
    }
}

/// Whether the call was quiet when `incident` struck `cell` (ADR-0089 §2).
fn is_quiet(incident: Incident, cell: &CellReport) -> bool {
    Around::of(incident).is_kept(cell.silent_for, cell.next_after)
}

/// A call of `shape` over connections, silent for `silent_for` at the strike of `cut`, that
/// is not quiet at it may lose one request with its worker or its proxy, which nobody sends
/// again: its parties may each miss that one. Whether they may.
pub(super) fn excuse_what_dies_unread(
    shape: &dyn SweepShape,
    cut: Cut,
    silent_for: Duration,
    fh: &FailoverHarness,
) -> bool {
    let next_after = match cut.at {
        At::Silent(at) => at.before_the_next,
        At::Turn(_) | At::Exit(_) => Duration::ZERO,
    };
    let is_quiet = Around::of(cut.incident).is_kept(silent_for, Some(next_after));
    let may_miss = shape.connections().is_some() && !cut.incident.is_planned() && !is_quiet;
    if may_miss {
        fh.excuse_one_lost_message();
    }
    may_miss
}

/// Whether the parties of the call of `cell` are promised nothing: `shape` is on
/// connections, where a message lost with the primary is sent by nobody again, and the
/// call was not quiet when the incident struck (ADR-0089 §2). A primary that stops on
/// purpose loses no message, so every call is promised the uncut run.
pub(super) fn is_promised_nothing(
    shape: &dyn SweepShape,
    incident: Option<Incident>,
    cell: &CellReport,
) -> bool {
    let is_owed = |incident: Incident| incident.is_planned() || is_quiet(incident, cell);
    shape.connections().is_some() && cell.tier.is_some() && !incident.is_some_and(is_owed)
}

/// Expand shapes into the quiet sweep's tests, one per shape and incident,
/// each holding its cells to the ratchet at `$ratchet` (a path):
/// `quiet_sweep::<shape>::<incident>`; and one per shape and stream transport, uncut
/// ([`uncut_over`](super::uncut_over)): `quiet_sweep::<shape>::over_tcp` and `over_tls`.
#[macro_export]
macro_rules! quiet_sweep {
    (ratchet: $ratchet:expr; $( $name:ident => $shape:expr ),+ $(,)?) => {
        mod quiet_sweep {
            #[allow(unused_imports)]
            use super::*;
            $(
                mod $name {
                    #[allow(unused_imports)]
                    use super::*;
                    use $crate::sweep::{quiet::quiet_sweep, uncut_over, Incident, Ratchet};
                    use $crate::Transport;

                    fn run(incident: Incident) {
                        quiet_sweep(&$shape, incident, &Ratchet::load($ratchet));
                    }

                    #[test]
                    fn primary_killed() {
                        run(Incident::PrimaryKilled);
                    }

                    #[test]
                    fn primary_killed_unannounced() {
                        run(Incident::PrimaryKilledUnannounced);
                    }

                    #[test]
                    fn primary_rebooted() {
                        run(Incident::PrimaryRebooted);
                    }

                    #[test]
                    fn backup_killed() {
                        run(Incident::BackupKilled);
                    }

                    #[test]
                    fn over_tcp() {
                        uncut_over(&$shape, Transport::Tcp);
                    }

                    #[test]
                    fn over_tls() {
                        uncut_over(&$shape, Transport::Tls);
                    }
                }
            )+
        }
    };
}

/// Expand shapes into the quiet sweep's tests over a stream transport, one per shape and
/// incident, each holding its cells to the ratchet at `$ratchet` (a path):
/// `<transport>_quiet_sweep::<shape>::<incident>`.
#[macro_export]
macro_rules! stream_quiet_sweep {
    ($module:ident over $transport:ident, ratchet: $ratchet:expr;
     $( $name:ident => $shape:expr ),+ $(,)?) => {
        mod $module {
            #[allow(unused_imports)]
            use super::*;
            $(
                mod $name {
                    #[allow(unused_imports)]
                    use super::*;
                    use $crate::sweep::{quiet::stream_quiet_sweep, Incident, Ratchet};

                    fn run(incident: Incident) {
                        let over = $crate::Transport::$transport;
                        stream_quiet_sweep(&$shape, over, incident, &Ratchet::load($ratchet));
                    }

                    #[test]
                    fn primary_killed() {
                        run(Incident::PrimaryKilledUnannounced);
                    }

                    #[test]
                    fn primary_restarted() {
                        run(Incident::PrimaryRestarted);
                    }

                    #[test]
                    fn primary_vanished() {
                        run(Incident::PrimaryVanished);
                    }

                    #[test]
                    fn link_reset() {
                        run(Incident::LinkReset);
                    }

                    #[test]
                    fn primary_stopped() {
                        run(Incident::PrimaryStopped);
                    }

                    #[test]
                    fn primary_stopped_at_once() {
                        run(Incident::PrimaryStoppedAtOnce);
                    }
                }
            )+
        }
    };
}

/// Expand shapes into the quiet sweep's tests of two proxies, the address of the side of the
/// call `losing` names being struck, one per shape and incident, each holding its cells to the
/// ratchet at `$ratchet` (a path): `<module>::<shape>::<incident>`.
#[macro_export]
macro_rules! proxy_quiet_sweep {
    ($module:ident over $transport:ident, losing: $lost:ident, ratchet: $ratchet:expr;
     $( $name:ident => $shape:expr ),+ $(,)?) => {
        mod $module {
            #[allow(unused_imports)]
            use super::*;
            use $crate::sweep::{quiet::proxy_quiet_sweep, Incident, Lost, Ratchet};
            $(
                mod $name {
                    #[allow(unused_imports)]
                    use super::*;

                    fn run(incident: Incident) {
                        let struck = ($crate::Transport::$transport, Lost::$lost);
                        proxy_quiet_sweep(&$shape, struck, incident, &Ratchet::load($ratchet));
                    }

                    #[test]
                    fn proxy_killed() {
                        run(Incident::ProxyKilled);
                    }

                    #[test]
                    fn proxy_vanished() {
                        run(Incident::ProxyVanished);
                    }

                    #[test]
                    fn proxy_stopped() {
                        run(Incident::ProxyStopped);
                    }

                    #[test]
                    fn address_moved() {
                        run(Incident::AddressMoved);
                    }

                    #[test]
                    fn address_moved_unnoticed() {
                        run(Incident::AddressMovedUnnoticed);
                    }
                }
            )+
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sweep::catalogue::Basic;

    fn silent(before_the_next: Duration, own: bool) -> Point {
        let at = SilentAt { silence: 1, before_the_next, after_placement: PAUSE }.into();
        Point { at, own }
    }

    fn turn(point: TurnPoint) -> Point {
        Point { at: At::Turn(TurnAt { turn: 1, point }), own: true }
    }

    const ANSWERS_AFTER: Duration = Duration::from_secs(2);

    /// A party's message is late only when the proxy is not told of the kill:
    /// until its first repeat past the probe's verdict, 3.6 s after the kill.
    #[test]
    fn a_party_is_served_late_by_its_first_repeat_past_the_verdict() {
        let by = |incident| {
            BEFORE_THE_NEXT.map(|d| late_by(incident, silent(d, false), Duration::ZERO).as_millis())
        };
        assert_eq!(by(Incident::PrimaryKilledUnannounced), [7_500, 3_500, 500]);
        assert_eq!(by(Incident::PrimaryKilled), [0; 3]);
        assert_eq!(by(Incident::PrimaryRebooted), [0; 3]);
        assert_eq!(by(Incident::BackupKilled), [0; 3]);
    }

    /// A survivor sends a final it held at its first repeat, and asks the
    /// service again for one it did not.
    #[test]
    fn the_primarys_own_work_is_late_by_what_its_survivor_does_again() {
        let by = |incident, point| late_by(incident, point, ANSWERS_AFTER) - HOPS;
        let ms = Duration::from_millis;
        assert_eq!(by(Incident::PrimaryKilled, turn(TurnPoint::Applied)), ms(500));
        let unnoticed = probe_reads_dead_after();
        let held = turn(TurnPoint::Applied);
        assert_eq!(by(Incident::PrimaryKilledUnannounced, held), unnoticed + ms(500));
        assert_eq!(by(Incident::PrimaryKilled, turn(TurnPoint::Logged)), ms(2_000));
        assert_eq!(by(Incident::PrimaryKilled, silent(ms(700), true)), ms(1_300));
        assert_eq!(by(Incident::PrimaryRebooted, silent(ms(700), true)), ms(2_400));
        let point = turn(TurnPoint::Logged);
        assert_eq!(late_by(Incident::BackupKilled, point, ANSWERS_AFTER), Duration::ZERO);
    }

    /// Three turns spare 6 ms. An early message hides no late one.
    #[test]
    fn a_message_past_its_bound_or_too_early_is_a_finding() {
        let found = |late: &[Late]| {
            let late: Vec<_> = late.iter().map(|l| ("bob: BYE".to_string(), *l)).collect();
            untimely("cell", &late, Duration::from_millis(500), spared(&Basic, 3))
        };
        assert!(found(&[-6, 501]).is_some_and(|f| f.contains("bob: BYE is 501 ms late")));
        assert!(found(&[0, -7]).is_some());
        assert_eq!((found(&[-6, 0, 500]), found(&[])), (None, None));
    }
}
