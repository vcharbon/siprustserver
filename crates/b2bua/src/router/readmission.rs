//! The readmission gate (ADR-0055 §8): a node serves its reclaimed calls only
//! while its own endpoint reads ready in its membership. Until the proxy reads
//! the node alive, a response to a request it sends on a reclaimed call goes to
//! the call's other owner, which reads it as evidence of a lost write and ends
//! the call (§4). The proxy routes a call's own messages on the node's health
//! alone (ADR-0050 §4), which the node cannot read: one that reaches a parked
//! call ahead of the release is served, the copies met first
//! ([`meet_ahead`](super::reclaim::meet_ahead)). The bulk reclaim parks its
//! calls, nothing armed; the gate holds their arming, the straggler reclaims and
//! the refused reverse flushes that meet what they reclaim until the endpoint
//! reads ready, then releases the arming first and the commands in arrival order;
//! every other command passes. The gate follows the live sighting: a booting
//! process's first snapshot may still show the process it replaces ready, and a
//! readiness flap closes it again. A membership that does not show the node
//! itself holds nothing.
//!
//! The calls a bulk reclaim parked on turns of their own (`reclaim::deferred`)
//! are armed with the rest, each by a turn queued behind its park: the gate
//! keeps them with the arming, across every bulk pass until it is released.
//!
//! A bulk pass runs over many turns of the router loop (`bulk_reclaim`).
//! While one runs, the gate holds the reclaim commands whatever the endpoint
//! reads, and releases nothing: the commands it held run behind the arming,
//! as they run behind a pass that takes one turn.

use std::collections::BTreeSet;

use tokio::sync::watch;

use super::{ReplCommand, RouterCtx};

/// Holds the arming of parked calls and the reclaim commands of a node whose
/// endpoint does not read ready.
pub(super) struct ReadmissionGate {
    /// Whether the node's own endpoint reads ready; `None` when the
    /// membership does not show it.
    ready: Option<watch::Receiver<bool>>,
    /// Whether parked calls wait to be armed.
    arming: bool,
    /// The calls whose park a bulk reclaim deferred, to arm with the rest.
    deferred: BTreeSet<String>,
    held: Vec<ReplCommand>,
    /// Whether a bulk pass runs.
    passing: bool,
}

/// What the gate releases once the endpoint reads ready.
pub(super) struct Released {
    /// Arm the parked calls, before any command runs.
    pub(super) arm: bool,
    /// The deferred parks to arm with them ([`ReadmissionGate::defer`]).
    pub(super) deferred: Vec<String>,
    /// The held commands, in arrival order.
    pub(super) cmds: Vec<ReplCommand>,
}

/// The call whose copies `cmd` has meet, when it reclaims one.
fn reclaimed_by(cmd: &ReplCommand) -> Option<&str> {
    match cmd {
        ReplCommand::ReclaimCall(call_ref) | ReplCommand::ReverseFlushRefused { call_ref, .. } => {
            Some(call_ref)
        }
        _ => None,
    }
}

/// [`ReadmissionGate::admit`] of `cmd` by `gate`. The call of a reclaim it
/// holds is rechecked: its next turn meets the backup's write first (ADR-0045
/// item 12), whatever a turn before it found.
pub(super) fn admit(
    ctx: &RouterCtx,
    gate: &mut ReadmissionGate,
    cmd: ReplCommand,
) -> Option<ReplCommand> {
    let call_ref = reclaimed_by(&cmd).map(str::to_string);
    let runs = gate.admit(cmd);
    if let (None, Some(call_ref), Some(fence)) = (&runs, call_ref, &ctx.thaw) {
        fence.meeting_held(&call_ref);
    }
    runs
}

impl ReadmissionGate {
    /// A gate over `ready`, the node's own endpoint as its membership shows
    /// it; `None` opens it for good.
    pub(super) fn new(ready: Option<watch::Receiver<bool>>) -> Self {
        Self { ready, arming: false, deferred: BTreeSet::new(), held: Vec::new(), passing: false }
    }

    /// A bulk pass starts: the gate holds every reclaim command until it ends.
    pub(super) fn pass_starts(&mut self) {
        self.passing = true;
    }

    /// The bulk pass ended.
    pub(super) fn pass_ends(&mut self) {
        self.passing = false;
    }

    /// A bulk reclaim parked `call_refs` on turns of their own: each is armed
    /// with the next arming, by a turn queued behind its park.
    pub(super) fn defer(&mut self, call_refs: impl IntoIterator<Item = String>) {
        self.deferred.extend(call_refs);
    }

    /// The deferred arming of `call_ref` met the endpoint not reading ready
    /// and left the call parked: it is armed with the next release.
    pub(super) fn held_back(&mut self, call_ref: &str) {
        self.deferred.insert(call_ref.to_string());
        self.arming = true;
    }

    /// The arming pass stopped, the endpoint no longer reading ready: the
    /// calls it left parked, its `deferred` parks not armed yet and the
    /// commands `then` released behind it are held again, ahead of every
    /// command held since.
    pub(super) fn arming_stopped(&mut self, deferred: Vec<String>, then: Vec<ReplCommand>) {
        self.passing = false;
        self.arming = true;
        self.deferred.extend(deferred);
        self.held.splice(0..0, then);
    }

    /// `cmd` when it runs now: it reclaims nothing, or no bulk pass runs and
    /// the gate is open and holds nothing older. Otherwise `cmd` is held.
    pub(super) fn admit(&mut self, cmd: ReplCommand) -> Option<ReplCommand> {
        if reclaimed_by(&cmd).is_none() || (!self.passing && self.holds_nothing() && self.is_open())
        {
            return Some(cmd);
        }
        self.held.push(cmd);
        None
    }

    /// The deferred parks to arm now with the calls a bulk reclaim just
    /// parked, when the gate is open and holds nothing. Otherwise their
    /// arming is held, and released ahead of every held command.
    pub(super) fn arm_now(&mut self) -> Option<Vec<String>> {
        if self.holds_nothing() && self.is_open() {
            return Some(std::mem::take(&mut self.deferred).into_iter().collect());
        }
        self.arming = true;
        None
    }

    /// What the gate held, once the endpoint reads ready; pending while the
    /// gate holds nothing, a bulk pass runs, or the gate stays closed.
    pub(super) async fn released(&mut self) -> Released {
        if self.holds_nothing() || self.passing {
            return std::future::pending().await;
        }
        while !self.is_open() {
            let Some(ready) = self.ready.as_mut() else { break };
            if ready.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
        tracing::info!(
            node = observe::node(),
            arming = self.arming,
            held = self.held.len(),
            "own endpoint reads ready; held reclaim released"
        );
        Released {
            arm: std::mem::take(&mut self.arming),
            deferred: std::mem::take(&mut self.deferred).into_iter().collect(),
            cmds: std::mem::take(&mut self.held),
        }
    }

    fn holds_nothing(&self) -> bool {
        !self.arming && self.held.is_empty()
    }

    fn is_open(&mut self) -> bool {
        self.ready.as_mut().is_none_or(|ready| *ready.borrow_and_update())
    }
}

#[cfg(test)]
mod tests;
