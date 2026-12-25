//! The quiet sweep (ADR-0089): every shape is cut in its silences. A call is
//! quiet at an incident when no message of it was on any hop for one sync cap
//! before; what its parties send afterwards, however soon, is part of what they
//! are promised. Each silence of the uncut call is cut at each of
//! `BEFORE_THE_NEXT` ahead of the message that ends it, and, when the primary
//! ends it by a turn of its own (a timer, a backend's answer), at that turn's
//! sub-points.
//!
//! A cell is named `<shape>/quiet/<incident>/<cut point>`. It is held to the
//! uncut run as a turn-point cell is and, when it was quiet by its own record,
//! to what its incident may delay (`late_by`); only then does it count as
//! Guaranteed.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use b2bua::cdr::CdrRecord;
use b2bua::repl::{SyncLevel, WritePath};
use scenario_harness::actor::ActorScenario;
use scenario_harness::realcall::CallEnv;
use sip_net_testkit::RecordedSipEntry;
use sip_retransmit::{Class, Schedule};

use super::aftermath::{probe_reads_dead_after, READY_POLL, REBOOT_AFTER};
use super::at::{At, SilentAt};
use super::{in_cell, panic_text, run_cell, uncut, uncut_finding};
use super::{CellReport, Cut, Incident, Ran, Ratchet, ServiceDeadline, SweepShape};
use crate::cluster::ClusterRecipe;
use crate::turn_points::{Turn, TurnAt, TurnPoint};
use crate::windows::Tier;

/// How long before the message that ends a silence the incident strikes: as it
/// leaves; while the backup still reads the primary's last frame as life; and
/// about when a proxy nobody told reads the primary dead.
const BEFORE_THE_NEXT: [Duration; 3] =
    [Duration::from_millis(1), Duration::from_millis(700), Duration::from_millis(3_500)];

/// How long the parties pause: past every [`BEFORE_THE_NEXT`] and the silence
/// ahead of it.
const PAUSE: Duration = Duration::from_secs(10);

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
    let last = entries.iter().map(over).max().unwrap_or(0);
    Duration::from_millis(now_ms.saturating_sub(last))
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
struct Point {
    at: At,
    /// The primary ends it, by a turn of its own; else a party's message.
    own: bool,
}

/// The cut points of `silences`, in a call of `turns`: each instant at least the
/// sync cap into its silence, and the sub-points of the turn that ended it.
fn cut_points(silences: &[Silence], turns: &[Turn]) -> Vec<Point> {
    let mut points = Vec::new();
    for (i, silence) in silences.iter().enumerate() {
        let ender = silence.turn.and_then(|turn| Some((turn, turns.get(turn - 1)?)));
        let own = ender.is_some();
        for before_the_next in BEFORE_THE_NEXT {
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

/// The finding of a cell whose latest message is `latest`, past `bound`.
fn too_late(name: &str, latest: Option<&(String, u64)>, bound: Duration) -> Option<String> {
    let (what, late) = latest.filter(|(_, late)| Duration::from_millis(*late) > bound)?;
    Some(format!("[{name}] {what} is {late} ms late, past {bound:?}"))
}

/// `shape`, its parties pausing [`PAUSE`] between their acts.
struct Paused<'a>(&'a dyn SweepShape);

impl SweepShape for Paused<'_> {
    fn id(&self) -> &'static str {
        self.0.id()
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
        env.ring_delay = PAUSE;
        env.talk_time = PAUSE;
        env.reinvite_gap = PAUSE;
        env.options_cadence = PAUSE;
        env.options_hold = 2 * PAUSE;
        env.long_hold = env.long_hold.max(2 * PAUSE);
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

/// Cut `shape` by `incident` in every silence of its baseline, at the `applied`
/// sync level, and hold the failing cells and the count of the quiet Guaranteed
/// ones to `ratchet`. Panics on a shape with no silence to cut.
pub fn quiet_sweep(shape: &dyn SweepShape, incident: Incident, ratchet: &Ratchet) {
    let level = SyncLevel::Applied;
    let shape = &Paused(shape);
    let prefix = format!("{}/quiet/{}/", shape.id(), incident.label());
    let uncut = super::baseline(shape, level);
    let points = cut_points(&uncut.silences, &uncut.turns);
    assert!(!points.is_empty(), "{prefix}*: no silence to cut, so nothing is tested");
    let mut ran = Vec::new();
    for point in points {
        let cut = Cut { at: point.at, incident };
        let bound = late_by(incident, point, shape.service_answers_after());
        let name = format!("{prefix}{}", cut.at.label());
        let sink = Mutex::default();
        let outcome =
            in_cell(&name, || run_cell(shape, &name, Some(cut), level, false, None, &sink));
        let measured = sink.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
        let latest = uncut::latest(&uncut.observed, &measured.observed);
        let quiet = is_quiet(&measured);
        eprintln!("[{name}] silent for {:?}, latest {latest:?}", measured.silent_for);
        let failure = match outcome {
            Err(payload) => Some(panic_text(payload.as_ref())),
            Ok(_) => uncut_finding(&name, incident, &uncut.observed, &measured)
                .or_else(|| too_late(&name, latest.as_ref().filter(|_| quiet), bound)),
        };
        ran.push(Ran { name, at: cut.at, measured, window: Default::default(), failure });
    }
    let guaranteed = ran
        .iter()
        .filter(|r| r.measured.tier == Some(Tier::Guaranteed) && is_quiet(&r.measured))
        .count();
    eprintln!("{prefix}: {} cells, {guaranteed} quiet and guaranteed", ran.len());
    super::report::write(&prefix, &ran, 0);
    ratchet.hold(&prefix, &ran, guaranteed, &[]);
}

/// Whether the call was quiet when the incident struck `cell`.
fn is_quiet(cell: &CellReport) -> bool {
    cell.silent_for >= WritePath::default().sync_cap
}

/// Expand shapes into the quiet sweep's tests, one per shape and incident,
/// each holding its cells to the ratchet at `$ratchet` (a path):
/// `quiet_sweep::<shape>::<incident>`.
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
                    use $crate::sweep::{quiet::quiet_sweep, Incident, Ratchet};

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
                }
            )+
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn a_message_past_its_bound_is_a_finding() {
        let latest = ("bob: REQ BYE".to_string(), 501);
        let bound = Duration::from_millis(500);
        let found = too_late("cell", Some(&latest), bound).expect("one ms past");
        assert!(found.contains("bob: REQ BYE is 501 ms late"), "{found}");
        assert_eq!(too_late("cell", Some(&(latest.0, 500)), bound), None);
        assert_eq!(too_late("cell", None, bound), None);
    }
}
