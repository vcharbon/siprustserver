//! The turn-point seam (ADR-0055 §13): a test observes every turn of a call at
//! its sub-points and may hold the turn there, so an incident lands at an exact
//! instant of the turn. It also hears each turn of the router loop and may
//! hold the loop there, so events queue behind it as behind a starved process,
//! and each step of the work the node's calls share, where it may panic.
//! A worker built without a probe — production — tests one `Option` per
//! sub-point and builds no mark.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use b2bua_sdk::event::CallEvent;

/// A sub-point of a turn. Under the `applied` sync level a turn whose write
/// the backup applied before the cap runs `Logged → Applied → Left`; under
/// `off`, or past the cap, `Logged → Left → Applied` (ADR-0055 §13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TurnPoint {
    /// The turn persisted the call and handed its write to replication (a turn
    /// that writes nothing stands here too); none of its effects has left.
    Logged,
    /// The turn's last outbox entry left: its effects are handed to the
    /// transport and to the outside services.
    Left,
    /// A backup applied a primary's write of the call.
    Applied,
}

/// Why an outbox entry left (ADR-0055 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Released {
    /// It waited for nothing: the `off` level, or a call with no live,
    /// bootstrapped backup.
    AtOnce,
    /// Its backup applied the write that records it.
    Applied,
    /// The cap expired first.
    Capped,
    /// The flow to its backup went down first.
    BackupLost,
    /// The call was released here (a stand-down, a self-release): its copy's
    /// write records the effects.
    CallReleased,
    /// The call's backup wrote the call since the entry was queued, while the
    /// thaw fence held it, or discharged it (ADR-0045 item 12, ADR-0047 D8):
    /// the backup served the call meanwhile: a turn's entry sends none of its
    /// SIP, relay statements, limiter releases or outside requests, and
    /// releases what the transaction layer holds for it as for a turn landing
    /// nothing.
    Superseded,
}

impl Released {
    /// Every reason, in the exposition order of
    /// `b2bua_repl_outbox_released_total`.
    pub const ALL: [Released; 6] = [
        Released::AtOnce,
        Released::Applied,
        Released::Capped,
        Released::BackupLost,
        Released::CallReleased,
        Released::Superseded,
    ];

    /// The `reason` label of `b2bua_repl_outbox_released_total`. The counter
    /// counts under the `applied` level only, where [`AtOnce`](Self::AtOnce)
    /// means the call had no live, bootstrapped backup to wait for.
    pub const fn label(self) -> &'static str {
        match self {
            Released::Applied => "applied",
            Released::Capped => "capped",
            Released::BackupLost => "backup_lost",
            Released::AtOnce => "no_live_backup",
            Released::CallReleased => "call_released",
            Released::Superseded => "superseded",
        }
    }
}

/// A step of a turn's outbox entry that is no message of the turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryStep {
    /// The ACK the transaction layer holds for the turn is released.
    Ack,
    /// The answers to the CANCEL the layer holds for the turn are released.
    Cancel,
    /// The first provisional of the re-INVITE the turn took is released.
    Trying,
    /// The server transaction of an answered INVITE is let go.
    Relinquish,
    /// A limiter hold of the turn is handed to the release queue.
    LimiterRelease,
    /// A request of the turn to an outside service is started.
    Callout,
}

impl TurnPoint {
    /// The point's name in a cell id.
    pub fn label(self) -> &'static str {
        match self {
            TurnPoint::Logged => "logged",
            TurnPoint::Left => "left",
            TurnPoint::Applied => "applied",
        }
    }
}

/// One node reaching one sub-point for one call.
#[derive(Clone, Debug)]
pub struct TurnMark<'a> {
    /// The ordinal of the node at the sub-point.
    pub node: &'a str,
    pub call_ref: &'a str,
    pub point: TurnPoint,
    /// The call's `(primary, backup)` write counters: as the turn left them
    /// ([`Logged`](TurnPoint::Logged), [`Left`](TurnPoint::Left)), or as the
    /// applied write carries them ([`Applied`](TurnPoint::Applied)).
    pub version: (i64, i64),
    /// Whether the turn wrote the call to replication; an applied write is one.
    pub wrote: bool,
    /// The applied write removes the call.
    pub removed: bool,
    /// The turn handled a SIP request, not a response, a timer or an
    /// off-turn answer.
    pub on_request: bool,
    /// The turn was taken on the answer to a request sent off the call's
    /// turn, or on its deadline's expiry (ADR-0039).
    pub on_answer: bool,
    /// The turn sent a request to an outside service, whose answer a later
    /// turn takes.
    pub called_out: bool,
    /// The turn sent again requests another node had sent off the call's
    /// turn (ADR-0039 decision 5).
    pub resent: bool,
    /// The turn asked again the routing decision another node had asked
    /// (ADR-0047 D4).
    pub reasked: bool,
    /// Why the turn's last outbox entry left: set on [`Left`](TurnPoint::Left)
    /// only.
    pub released: Option<Released>,
    /// The call had a live, bootstrapped backup holding an entry of it when
    /// the turn logged its write, the one its outbox entries wait for: set on
    /// [`Logged`](TurnPoint::Logged) only.
    pub backed: bool,
}

/// A step of the work a node's calls share, outside any call's turn: the
/// router's intake of an event, the reclaim of one call, the reap of one
/// expired body and the timer driver's turn on one timer. A call's own turn
/// takes the reclaim's steps too, when it runs one deferred to it.
#[derive(Clone, Copy, Debug)]
pub enum SharedStep<'a> {
    /// The router takes the event in, nothing of it judged yet.
    Event(&'a CallEvent),
    /// The intake of the event panicked; what it is owed is judged next.
    Lost(&'a CallEvent),
    /// A stored call is parked next, its lock held: the bulk pass has read its
    /// body, a turn of the call's own queue reads it now.
    Park(&'a str),
    /// The stored call is made resident next, to be parked.
    Insert(&'a str),
    /// The call is made resident; it is not marked parked yet.
    Placed(&'a str),
    /// The stored body of a call that cannot be parked is read next, to be
    /// ended.
    Unparkable(&'a str),
    /// The parked call's mark is cleared; nothing of it is armed yet.
    Arm(&'a str),
    /// The armed call is undecided, its transaction seeded; it is not settled
    /// yet.
    Settle(&'a str),
    /// Whether the primary of the expired body's call is gone is judged next.
    Judge(&'a str),
    /// The expired body of the call is about to be paid what it is owed.
    Reap(&'a str),
    /// The new INVITE of the call was admitted; its turn is not queued yet.
    Admitted(&'a str),
    /// This expired body, as it was stored, is decoded next.
    Decode(&'a [u8]),
    /// A peer's record of the call, read off its replication stream, is applied
    /// next.
    Record(&'a str),
    /// The copy of the call an earlier pass of a bootstrap carried, and the
    /// last did not, is dropped next.
    Uncarried(&'a str),
    /// A timer of the call is armed next, the instance it replaces gone.
    Arming(&'a str),
    /// A timer of the call is due; its fire is handed to the router next.
    Firing(&'a str),
    /// The body of a gone primary's call is read next, its limiter set to be
    /// marked due.
    Refresh(&'a str),
    /// The message, held on a dead verdict that is refuted, is let go next.
    Refuted(&'a CallEvent),
}

/// What a probe hands back to hold a turn: the turn goes on once it resolves.
/// A hold that never resolves freezes the task at the sub-point, as a killed
/// process stands.
pub type Hold = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The observer a test installs.
pub trait TurnProbe: Send + Sync {
    /// Called at every sub-point of every turn; `Some` holds the turn there.
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold>;

    /// Called when the transaction layer of `node` sent at their bound
    /// messages it held for a turn of `call_ref` (`None` when the layer no
    /// longer knew the transaction): they left before that turn's write.
    fn bound_passed(&self, _node: &str, _call_ref: Option<&str>) {}

    /// Called by the router loop of `node` each time it takes work, before it
    /// handles it; `Some` holds the loop there, and everything queued for it
    /// waits.
    fn router_turn(&self, _node: &str) -> Option<Hold> {
        None
    }

    /// Called by the takeover sweep of `node` before it takes each call; `Some`
    /// holds the sweep there, as a large partition's reads stretch it.
    fn sweep_step(&self, _node: &str) -> Option<Hold> {
        None
    }

    /// Called by the release of `call_ref` on `node` once the call left the
    /// live map and before its timers, transactions and queue are torn down;
    /// `Some` holds the release there.
    fn release_step(&self, _node: &str, _call_ref: &str) -> Option<Hold> {
        None
    }

    /// Called by a takeover of `call_ref` on `node` once it read the replica
    /// and before the copy is served and marked; `Some` holds it there.
    fn takeover_read(&self, _node: &str, _call_ref: &str) -> Option<Hold> {
        None
    }

    /// Called on `node` once the outbox released a rider of `call_ref` (what
    /// the router sends behind a call's write outside a handler turn), before
    /// it is sent; `Some` holds it there, and the call's later entries wait
    /// behind it, as a starved drainer stands.
    fn rider_step(&self, _node: &str, _call_ref: &str) -> Option<Hold> {
        None
    }

    /// Called on `node` as a turn's outbox entry of `call_ref` is about to
    /// put one of the turn's messages on the wire; `Some` holds it there.
    fn send_step(&self, _node: &str, _call_ref: &str) -> Option<Hold> {
        None
    }

    /// Called on `node` as a turn's outbox entry of `call_ref` starts `step`.
    fn entry_step(&self, _node: &str, _call_ref: &str, _step: EntryStep) {}

    /// Called by `node` at each [`SharedStep`]: a probe that panics here
    /// panics that step.
    fn shared_step(&self, _node: &str, _step: SharedStep<'_>) {}

    /// The backup, by ordinal, of a new call of `node` the proxy gave none;
    /// `None` leaves it with none.
    fn unplaced_backup(&self, _node: &str) -> Option<String> {
        None
    }

    /// Whether a node back from a restart leaves the keepalives of the calls
    /// it takes back where they were due, not spread ahead of it.
    fn keeps_probe_schedule(&self) -> bool {
        false
    }
}

/// The handle a worker carries: no probe by default.
#[derive(Clone, Default)]
pub struct TurnProbes(Option<Arc<dyn TurnProbe>>);

impl TurnProbes {
    /// A handle reporting to `probe`.
    pub fn new(probe: Arc<dyn TurnProbe>) -> Self {
        Self(Some(probe))
    }

    /// Report that the transaction layer of `node` sent held messages of
    /// `call_ref` at their bound.
    pub fn bound_passed(&self, node: &str, call_ref: Option<&str>) {
        if let Some(probe) = &self.0 {
            probe.bound_passed(node, call_ref);
        }
    }

    /// Whether a probe is installed.
    pub fn installed(&self) -> bool {
        self.0.is_some()
    }

    /// Report that the router loop of `node` took work and wait out the hold,
    /// if any.
    pub(crate) async fn router_turn(&self, node: &str) {
        let Some(probe) = &self.0 else {
            return;
        };
        if let Some(hold) = probe.router_turn(node) {
            hold.await;
        }
    }

    /// Report that the takeover sweep of `node` is about to take a call and
    /// wait out the hold, if any.
    pub(crate) async fn sweep_step(&self, node: &str) {
        let Some(probe) = &self.0 else {
            return;
        };
        if let Some(hold) = probe.sweep_step(node) {
            hold.await;
        }
    }

    /// Report that the release of `call_ref` on `node` dropped the call from
    /// the live map and wait out the hold, if any.
    pub(crate) async fn release_step(&self, node: &str, call_ref: &str) {
        let Some(probe) = &self.0 else {
            return;
        };
        if let Some(hold) = probe.release_step(node, call_ref) {
            hold.await;
        }
    }

    /// Report that a takeover of `call_ref` on `node` read the replica; the
    /// hold to wait out, if any. A plain call, not an await: a caller with no
    /// probe holds its read across no suspension point.
    pub(crate) fn takeover_read(&self, node: &str, call_ref: &str) -> Option<Hold> {
        self.0.as_ref().and_then(|probe| probe.takeover_read(node, call_ref))
    }

    /// Report that the outbox of `node` released a rider of `call_ref` and
    /// wait out the hold, if any.
    pub(crate) async fn rider_step(&self, node: &str, call_ref: &str) {
        let Some(probe) = &self.0 else {
            return;
        };
        if let Some(hold) = probe.rider_step(node, call_ref) {
            hold.await;
        }
    }

    /// Report that `node` is about to send a message of a turn of `call_ref`
    /// and wait out the hold, if any.
    pub(crate) async fn send_step(&self, node: &str, call_ref: &str) {
        let Some(probe) = &self.0 else {
            return;
        };
        if let Some(hold) = probe.send_step(node, call_ref) {
            hold.await;
        }
    }

    /// Report that an outbox entry of `call_ref` on `node` starts `step`.
    pub(crate) fn entry_step(&self, node: &str, call_ref: &str, step: EntryStep) {
        if let Some(probe) = &self.0 {
            probe.entry_step(node, call_ref, step);
        }
    }

    /// Report that `node` is at `step`.
    pub(crate) fn shared_step(&self, node: &str, step: SharedStep<'_>) {
        if let Some(probe) = &self.0 {
            probe.shared_step(node, step);
        }
    }

    /// Where a new call of `node` the proxy gave no backup is placed: nowhere
    /// without a probe.
    pub(crate) fn unplaced(&self, node: &str) -> Option<crate::store::CallTopology> {
        let backup = self.0.as_ref()?.unplaced_backup(node)?;
        Some(crate::store::CallTopology::new(node, backup, 1, 0))
    }

    /// Whether the restored keepalives stay where they were due; not without a
    /// probe.
    pub(crate) fn keeps_probe_schedule(&self) -> bool {
        self.0.as_ref().is_some_and(|probe| probe.keeps_probe_schedule())
    }

    /// Report the sub-point `mark` builds and wait out the hold, if any. The
    /// mark is built only when a probe is installed.
    pub(crate) async fn at<'a>(&self, mark: impl FnOnce() -> TurnMark<'a>) {
        let Some(probe) = &self.0 else {
            return;
        };
        if let Some(hold) = probe.reached(&mark()) {
            hold.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Seen(Mutex<Vec<(TurnPoint, (i64, i64))>>);

    impl TurnProbe for Seen {
        fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
            self.0.lock().unwrap().push((mark.point, mark.version));
            None
        }
    }

    fn mark(point: TurnPoint) -> TurnMark<'static> {
        let (version, on_request) = ((3, 0), true);
        TurnMark {
            node: "n1",
            call_ref: "c",
            point,
            version,
            wrote: true,
            removed: false,
            on_request,
            on_answer: false,
            called_out: false,
            resent: false,
            reasked: false,
            released: None,
            backed: true,
        }
    }

    #[tokio::test]
    async fn no_probe_builds_no_mark() {
        TurnProbes::default().at(|| unreachable!("a mark built with no probe")).await;
    }

    #[tokio::test]
    async fn an_installed_probe_sees_every_sub_point_in_order() {
        let seen = Arc::new(Seen::default());
        let probes = TurnProbes::new(seen.clone());
        probes.at(|| mark(TurnPoint::Logged)).await;
        probes.at(|| mark(TurnPoint::Left)).await;
        assert_eq!(
            *seen.0.lock().unwrap(),
            vec![(TurnPoint::Logged, (3, 0)), (TurnPoint::Left, (3, 0))]
        );
    }
}
