//! Turn points (ADR-0055 §13): every turn a call takes at its primary, numbered
//! from 1, with its three sub-points — the write handed to replication
//! ([`TurnPoint::Logged`]), the effects left ([`TurnPoint::Left`]) and the write
//! applied at the backup ([`TurnPoint::Applied`]). The cluster's workers report
//! to one [`TurnPoints`]; a test arms one sub-point of one turn and is handed
//! the turn, held there, the instant it is reached.
//!
//! A turn is numbered at the call's primary, the ordinal its `call_ref` names.
//! [`TurnPoint::Applied`] of turn `k` is the first write of the call the backup
//! applies that holds turn `k`'s: a later write covers it. A turn that wrote
//! nothing has no applied sub-point. [`TurnPoint::Left`] is reported by the
//! call's outbox, after later turns may have been taken: it names the turn by
//! the version that turn logged.
//!
//! Each turn records why its outbox entry left ([`Released`]). A cap release
//! while the harness holds an applied sub-point of the call is the harness's
//! own doing: the backup's position report waits behind that hold.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use b2bua::turn_probe::{EntryStep, Hold, TurnMark, TurnProbe};
pub use b2bua::{Released, TurnPoint};
use b2bua_harness::RouterPace;
use tokio::sync::oneshot;

/// One turn of a call at its primary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn {
    /// The call's `(primary, backup)` write counters as the turn left them.
    pub version: (i64, i64),
    /// Whether the turn wrote the call to replication.
    pub wrote: bool,
    /// Whether the turn handled a SIP request rather than a response, a timer
    /// or an off-turn answer.
    pub on_request: bool,
    /// Whether the turn was taken on an outside service's answer, or on its
    /// deadline's expiry (ADR-0039).
    pub on_answer: bool,
    /// Whether the turn sent a request to an outside service.
    pub called_out: bool,
    /// Why the turn's outbox entry left, once it did.
    pub released: Option<Released>,
    /// The entry left at the cap while the harness held an applied sub-point
    /// of the call.
    pub capped_by_harness: bool,
    /// The backup applied a write holding this turn's.
    pub applied: bool,
    /// The call had a live, bootstrapped backup when the turn logged its
    /// write.
    pub backed: bool,
}

impl Turn {
    /// The sub-points this turn has, in the order the `applied` sync level
    /// reaches them: [`TurnPoint::Applied`] only when it wrote.
    pub fn points(&self) -> &'static [TurnPoint] {
        if self.wrote {
            &[TurnPoint::Logged, TurnPoint::Applied, TurnPoint::Left]
        } else {
            &[TurnPoint::Logged, TurnPoint::Left]
        }
    }

    /// The turn's outbox entry left at the cap of its own accord: not because
    /// the backup left, nor while the harness held an applied sub-point.
    pub fn cap_hit(&self) -> bool {
        self.released == Some(Released::Capped) && !self.capped_by_harness
    }
}

/// A node's transaction layer sent messages it held for a turn of a call at
/// their bound, before that turn's write (ADR-0055 §3). `call_ref` is `None`
/// when the layer no longer knew the transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundPass {
    pub node: String,
    pub call_ref: Option<String>,
}

/// A sub-point of one turn: where an incident arms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TurnAt {
    /// The turn, numbered from 1.
    pub turn: usize,
    pub point: TurnPoint,
}

impl TurnAt {
    /// The sub-point's name in a cell id: `t3-left`.
    pub fn label(&self) -> String {
        format!("t{}-{}", self.turn, self.point.label())
    }
}

/// The armed turn, held at its sub-point. Dropped without
/// [`release`](Self::release), the turn never goes on: the node stands frozen
/// at the sub-point, as a killed process does.
pub struct HeldTurn {
    /// The node holding the turn.
    pub node: String,
    pub call_ref: String,
    release: oneshot::Sender<()>,
}

impl HeldTurn {
    /// Let the turn go on.
    pub fn release(self) {
        let _ = self.release.send(());
    }
}

/// The turn points of every call the cluster serves. Installed on every worker
/// of a [`FailoverHarness`](crate::FailoverHarness).
#[derive(Default)]
pub struct TurnPoints {
    inner: Mutex<Inner>,
    /// The calls whose applied sub-point the harness holds now, with how many
    /// holds.
    applied_held: Arc<Mutex<BTreeMap<String, usize>>>,
    /// Draws the place of a sub-point in the order of the run's recorded
    /// messages: the recording's own sequencer.
    stamp: Option<Stamp>,
    /// The pace of each worker's router loop.
    router_pace: Arc<RouterPace>,
    /// How long each worker's takeover sweep spends on its next calls, in
    /// order; the last stands for every later one.
    sweep_pace: Mutex<Vec<std::time::Duration>>,
    /// How long each worker holds a rider the outbox released before it sends
    /// it, by ordinal.
    rider_pace: Mutex<BTreeMap<String, std::time::Duration>>,
    /// How long each worker's takeover holds between its read of the replica
    /// and its copy's mark, by ordinal.
    takeover_read_pace: Mutex<BTreeMap<String, std::time::Duration>>,
    /// The workers whose next message of a turn panics as it leaves.
    failing_sends: Mutex<std::collections::BTreeSet<String>>,
    /// The workers whose next rider panics as it leaves.
    failing_riders: Mutex<std::collections::BTreeSet<String>>,
    /// The step, no message of a turn, whose next run panics, by ordinal.
    failing_steps: Mutex<BTreeMap<String, EntryStep>>,
}

/// A source of places in the order of the run's recorded messages.
pub type Stamp = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Default)]
struct Inner {
    /// Every call's turns at its primary, by `call_ref`, in the order calls
    /// took their first turn.
    calls: BTreeMap<String, Vec<Turn>>,
    order: Vec<String>,
    armed: Option<Armed>,
    /// A node sent again requests another had sent off a call's turn.
    resent: bool,
    /// A node asked again a call's routing decision another had asked.
    reasked: bool,
    /// Every node whose transaction layer sent messages held for a turn of
    /// a call at their bound, before that turn's write, with the call, once
    /// each, in the order they first did.
    bound_passes: Vec<BoundPass>,
    /// The calls whose delete a backup applied.
    removed: std::collections::BTreeSet<String>,
    /// Where each call's turn sub-points first stood in the order of the
    /// run's recorded messages.
    stamps: BTreeMap<(String, TurnAt), u64>,
    /// The turns the applied write being taken covers for the first time.
    newly_applied: Vec<usize>,
}

/// An arm on the first call that takes a turn.
struct Armed {
    at: TurnAt,
    reached: oneshot::Sender<HeldTurn>,
}

impl TurnPoints {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Turn points that place each sub-point in the order of the run's
    /// recorded messages, drawing from `stamp`.
    pub fn stamped(stamp: Stamp) -> Arc<Self> {
        Arc::new(Self { stamp: Some(stamp), ..Self::default() })
    }

    /// The pace of each worker's router loop: every worker runs free until a
    /// test sets one.
    pub fn router_pace(&self) -> &Arc<RouterPace> {
        &self.router_pace
    }

    /// From now on a worker's takeover sweep spends `holds[i]` before it takes
    /// its `i`-th call, the last hold standing for every later one: the
    /// duration of a sweep over a large partition.
    pub fn pace_sweep(&self, holds: &[std::time::Duration]) {
        *locked(&self.sweep_pace) = holds.to_vec();
    }

    /// From now on each takeover on `node` holds `hold` between its read of the
    /// replica and its copy's mark, as a busy node's awaits stretch it. A zero
    /// `hold` lets takeovers run on.
    pub fn pace_takeover_read(&self, node: &str, hold: std::time::Duration) {
        locked(&self.takeover_read_pace).insert(node.to_string(), hold);
    }

    /// From now on `node` holds each rider its outbox released `hold` before
    /// it sends it, and the call's later entries wait behind it: the drainer
    /// of a starved process. A zero `hold` lets riders go at once.
    pub fn pace_riders(&self, node: &str, hold: std::time::Duration) {
        locked(&self.rider_pace).insert(node.to_string(), hold);
    }

    /// The next message a turn's outbox entry sends on `node` panics as it
    /// leaves; the later ones leave.
    pub fn fail_next_send(&self, node: &str) {
        locked(&self.failing_sends).insert(node.to_string());
    }

    /// The next rider `node` sends, what the router sends behind a call's write
    /// outside a handler turn, panics as it leaves; the later ones leave.
    pub fn fail_next_rider(&self, node: &str) {
        locked(&self.failing_riders).insert(node.to_string());
    }

    /// The next `step` an outbox entry runs on `node` panics as it starts; the
    /// later ones run.
    pub fn fail_next_step(&self, node: &str, step: EntryStep) {
        locked(&self.failing_steps).insert(node.to_string(), step);
    }

    /// Every bound pass of the run so far, the calls a backup deleted
    /// included.
    pub fn all_bound_passes(&self) -> Vec<BoundPass> {
        self.lock().bound_passes.clone()
    }

    /// Where each turn taken at `primary` started (its logged sub-point) in
    /// the order of the run's recorded messages.
    pub fn logged_stamps(&self, primary: &str) -> Vec<u64> {
        let inner = self.lock();
        let at_primary = |c: &str| call::call_ref_primary(c) == Some(primary);
        inner
            .stamps
            .iter()
            .filter(|((c, at), _)| at.point == TurnPoint::Logged && at_primary(c))
            .map(|(_, stamp)| *stamp)
            .collect()
    }

    /// Where `call_ref`'s sub-point `at` first stood in the order of the
    /// run's recorded messages, once it did and turn points are
    /// [`stamped`](Self::stamped).
    pub fn stamp_of(&self, call_ref: &str, at: TurnAt) -> Option<u64> {
        self.lock().stamps.get(&(call_ref.to_string(), at)).copied()
    }

    /// The last turn of `call_ref`, numbered from 1, that started before `place`
    /// in the order of the run's recorded messages.
    pub fn turn_before(&self, call_ref: &str, place: u64) -> Option<usize> {
        let logged = |((call, at), stamp): (&(String, TurnAt), &u64)| {
            (call == call_ref && at.point == TurnPoint::Logged && *stamp < place).then_some(at.turn)
        };
        self.lock().stamps.iter().filter_map(logged).max()
    }

    /// The turns `call_ref` took at its primary so far.
    pub fn turns(&self, call_ref: &str) -> Vec<Turn> {
        self.lock().calls.get(call_ref).cloned().unwrap_or_default()
    }

    /// Every call's turns at its primary so far, in the order the calls took
    /// their first turn.
    pub fn calls(&self) -> Vec<(String, Vec<Turn>)> {
        let inner = self.lock();
        let turns = |c: &String| inner.calls.get(c).cloned().unwrap_or_default();
        inner.order.iter().map(|c| (c.clone(), turns(c))).collect()
    }

    /// Every node whose transaction layer sent messages held for a turn of a
    /// call the cluster still holds at their bound so far, with the call,
    /// once each: a call whose delete a backup applied is no longer held.
    pub fn bound_passes(&self) -> Vec<BoundPass> {
        let inner = self.lock();
        let held = |p: &&BoundPass| p.call_ref.as_ref().is_none_or(|c| !inner.removed.contains(c));
        inner.bound_passes.iter().filter(held).cloned().collect()
    }

    /// The first call that took a turn on any node, with the turns its primary
    /// took so far: none when it died before the first.
    pub fn first_call(&self) -> Option<(String, Vec<Turn>)> {
        let inner = self.lock();
        let call_ref = inner.order.first()?.clone();
        let turns = inner.calls.get(&call_ref).cloned().unwrap_or_default();
        Some((call_ref, turns))
    }

    /// Whether a node sent again, this run, requests another node had sent
    /// off a call's turn (ADR-0039 decision 5).
    pub fn resent(&self) -> bool {
        self.lock().resent
    }

    /// Whether a node asked again, this run, a call's routing decision another
    /// node had asked (ADR-0047 D4).
    pub fn reasked(&self) -> bool {
        self.lock().reasked
    }

    /// Arm `at` on the first call that takes a turn; the returned receiver
    /// yields the turn held there once it is reached. Replaces any arm.
    pub fn arm(&self, at: TurnAt) -> oneshot::Receiver<HeldTurn> {
        let (reached, rx) = oneshot::channel();
        self.lock().armed = Some(Armed { at, reached });
        rx
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Inner {
    /// Record `mark`, placed at `stamp`, and say which turn of its call it
    /// stands at.
    fn record(
        &mut self,
        mark: &TurnMark<'_>,
        applied_held: bool,
        stamp: Option<u64>,
    ) -> Option<usize> {
        let turn = self.take(mark, applied_held)?;
        if let Some(stamp) = stamp {
            let firsts = match mark.point {
                TurnPoint::Applied => std::mem::take(&mut self.newly_applied),
                _ => vec![turn],
            };
            for k in firsts {
                let at = TurnAt { turn: k, point: mark.point };
                self.stamps.entry((mark.call_ref.to_string(), at)).or_insert(stamp);
            }
        }
        Some(turn)
    }

    /// Take `mark` into the call's turns and say which turn it stands at.
    fn take(&mut self, mark: &TurnMark<'_>, applied_held: bool) -> Option<usize> {
        self.resent |= mark.resent;
        self.reasked |= mark.reasked;
        let primary = call::call_ref_primary(mark.call_ref)?;
        let at_primary = primary == mark.node;
        if !self.order.iter().any(|c| c == mark.call_ref) {
            self.order.push(mark.call_ref.to_string());
        }
        match (mark.point, at_primary) {
            (TurnPoint::Logged, true) => {
                let turns = self.calls.entry(mark.call_ref.to_string()).or_default();
                let (version, wrote, on_request) = (mark.version, mark.wrote, mark.on_request);
                let (on_answer, called_out) = (mark.on_answer, mark.called_out);
                let (released, capped_by_harness, applied) = (None, false, false);
                turns.push(Turn {
                    version,
                    wrote,
                    on_request,
                    on_answer,
                    called_out,
                    released,
                    capped_by_harness,
                    applied,
                    backed: mark.backed,
                });
                Some(turns.len())
            }
            (TurnPoint::Left, true) => {
                let turns = self.calls.get_mut(mark.call_ref)?;
                // The earliest turn at this version not left yet: entries
                // leave in the order their turns queued them.
                let i =
                    turns.iter().position(|t| t.released.is_none() && t.version == mark.version)?;
                let turn = &mut turns[i];
                turn.released = mark.released;
                turn.capped_by_harness = applied_held && mark.released == Some(Released::Capped);
                Some(i + 1)
            }
            (TurnPoint::Applied, false) => {
                if mark.removed {
                    self.removed.insert(mark.call_ref.to_string());
                }
                let turns = self.calls.get_mut(mark.call_ref)?;
                let mut first = None;
                self.newly_applied.clear();
                for (i, t) in turns.iter_mut().enumerate().filter(|(_, t)| t.wrote) {
                    if covers(mark, t) {
                        if !t.applied {
                            self.newly_applied.push(i + 1);
                        }
                        t.applied = true;
                        first.get_or_insert(i + 1);
                    }
                }
                // The earliest written turn this write covers: the armed
                // turn's own check reads the arm below.
                first
            }
            _ => None,
        }
    }

    /// Whether `mark` reaches the armed sub-point: the armed call, the armed
    /// point, and the armed turn (for an applied write, one that covers it).
    fn reaches(&self, mark: &TurnMark<'_>, turn: usize) -> bool {
        let Some(armed) = &self.armed else {
            return false;
        };
        let call_ok = self.order.first().is_some_and(|c| c == mark.call_ref);
        if !call_ok || armed.at.point != mark.point {
            return false;
        }
        match mark.point {
            TurnPoint::Applied => self
                .calls
                .get(mark.call_ref)
                .and_then(|turns| turns.get(armed.at.turn.checked_sub(1)?))
                .is_some_and(|t| t.wrote && covers(mark, t)),
            _ => armed.at.turn == turn,
        }
    }
}

/// Whether the applied write `mark` holds the write of `turn`.
fn covers(mark: &TurnMark<'_>, turn: &Turn) -> bool {
    mark.removed || mark.version.0 >= turn.version.0
}

impl TurnProbe for TurnPoints {
    fn router_turn(&self, node: &str) -> Option<Hold> {
        self.router_pace.hold(node)
    }

    fn sweep_step(&self, _node: &str) -> Option<Hold> {
        let mut holds = locked(&self.sweep_pace);
        let hold = match holds.len() {
            0 => return None,
            1 => holds[0],
            _ => holds.remove(0),
        };
        (!hold.is_zero()).then(|| Box::pin(tokio::time::sleep(hold)) as Hold)
    }

    fn rider_step(&self, node: &str, _call_ref: &str) -> Option<Hold> {
        let fails = locked(&self.failing_riders).remove(node);
        assert!(!fails, "probe: a rider panics as it leaves {node}");
        let hold = locked(&self.rider_pace).get(node).copied()?;
        (!hold.is_zero()).then(|| Box::pin(tokio::time::sleep(hold)) as Hold)
    }

    fn send_step(&self, node: &str, _call_ref: &str) -> Option<Hold> {
        let fails = locked(&self.failing_sends).remove(node);
        assert!(!fails, "probe: a message panics as it leaves {node}");
        None
    }

    fn entry_step(&self, node: &str, _call_ref: &str, step: EntryStep) {
        let mut failing = locked(&self.failing_steps);
        let fails = failing.get(node) == Some(&step) && failing.remove(node).is_some();
        drop(failing);
        assert!(!fails, "probe: {step:?} panics on {node}");
    }

    fn takeover_read(&self, node: &str, _call_ref: &str) -> Option<Hold> {
        let hold = locked(&self.takeover_read_pace).get(node).copied()?;
        (!hold.is_zero()).then(|| Box::pin(tokio::time::sleep(hold)) as Hold)
    }

    fn bound_passed(&self, node: &str, call_ref: Option<&str>) {
        let pass = BoundPass { node: node.to_string(), call_ref: call_ref.map(str::to_string) };
        let mut inner = self.lock();
        if !inner.bound_passes.contains(&pass) {
            inner.bound_passes.push(pass);
        }
    }

    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        let applied_held = locked(&self.applied_held).contains_key(mark.call_ref);
        let stamp = self.stamp.as_ref().map(|s| s());
        let mut inner = self.lock();
        let turn = inner.record(mark, applied_held, stamp)?;
        if !inner.reaches(mark, turn) {
            return None;
        }
        let armed = inner.armed.take()?;
        let (release, held) = oneshot::channel::<()>();
        let turn =
            HeldTurn { node: mark.node.to_string(), call_ref: mark.call_ref.to_string(), release };
        // Nobody waiting: the turn goes on.
        if armed.reached.send(turn).is_err() {
            return None;
        }
        drop(inner);
        let applied = (mark.point == TurnPoint::Applied).then(|| mark.call_ref.to_string());
        if let Some(call_ref) = &applied {
            *locked(&self.applied_held).entry(call_ref.clone()).or_default() += 1;
        }
        let applied_held = self.applied_held.clone();
        Some(Box::pin(async move {
            if held.await.is_err() {
                std::future::pending::<()>().await;
            }
            if let Some(call_ref) = applied {
                let mut held = locked(&applied_held);
                if let Some(n) = held.get_mut(&call_ref) {
                    *n -= 1;
                    if *n == 0 {
                        held.remove(&call_ref);
                    }
                }
            }
        }))
    }
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied_delete(call_ref: &str) -> TurnMark<'_> {
        TurnMark {
            node: "b2",
            call_ref,
            point: TurnPoint::Applied,
            version: (3, 0),
            wrote: true,
            removed: true,
            on_request: false,
            on_answer: false,
            called_out: false,
            resent: false,
            reasked: false,
            released: None,
            backed: false,
        }
    }

    #[test]
    fn a_bound_pass_is_kept_by_node_and_call_until_the_call_is_deleted() {
        let points = TurnPoints::new();
        points.bound_passed("b1", Some("b1|c1|f1"));
        points.bound_passed("b1", Some("b1|c1|f1"));
        points.bound_passed("b2", Some("b1|c1|f1"));
        points.bound_passed("b1", Some("b1|c2|f2"));
        points.bound_passed("b2", None);
        let pass = |node: &str, call_ref: Option<&str>| BoundPass {
            node: node.to_string(),
            call_ref: call_ref.map(str::to_string),
        };
        assert_eq!(
            points.bound_passes(),
            [
                pass("b1", Some("b1|c1|f1")),
                pass("b2", Some("b1|c1|f1")),
                pass("b1", Some("b1|c2|f2")),
                pass("b2", None)
            ]
        );
        assert!(points.reached(&applied_delete("b1|c1|f1")).is_none());
        assert_eq!(points.bound_passes(), [pass("b1", Some("b1|c2|f2")), pass("b2", None)]);
    }
}
