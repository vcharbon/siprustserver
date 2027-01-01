//! What a call owes the SUT before its endpoints drop. A failed call: its
//! teardown transactions run to their end, its caller ACKs the non-2xx final
//! its CANCEL draws, and its callee legs answer what the SUT still sends
//! them; then what the call leaves once its traffic is
//! over. A call that did not fail, with an exchange still awaiting the SUT
//! at its end (a client transaction its final, a 2xx its ACK), is held the
//! same way with no quiesce; a recorded one settles in place instead: that
//! exchange runs to its end before the call is audited and recorded.

use std::sync::Arc;
use std::time::Duration;

use scenario_harness::realcall::RunStop;
use scenario_harness::Agent;
use tokio::sync::{oneshot, OwnedRwLockReadGuard, OwnedSemaphorePermit, RwLock};

use crate::class::CallOutcome;
use crate::mux::MuxNetwork;

/// What runs once a call's traffic is over.
type After = Box<dyn FnOnce() + Send>;

/// The record write: the call's final outcome, which the fold reads.
pub(crate) type Write = Box<dyn FnOnce() -> CallOutcome + Send>;

/// The ladder fold, of the call's final outcome.
pub(crate) type Fold = Box<dyn FnOnce(&CallOutcome) + Send>;

/// Where a call hands what runs once its traffic is over: at once for a call
/// not held, after its release for a held one.
pub(crate) struct Tail(Option<oneshot::Sender<After>>);

impl Tail {
    /// Whether the call is held: what it is handed runs after its release.
    pub(crate) fn is_held(&self) -> bool {
        self.0.is_some()
    }

    /// Write the call's record once its traffic is over when `awaited`, the
    /// record reading what the release settles, else now; fold its messages into its ladder, of the
    /// outcome the write settled, once its traffic is over; `last` runs
    /// after both.
    pub(crate) fn finish(self, write: Write, fold: Fold, last: After, awaited: bool) {
        let after: After = match awaited {
            true => Box::new(move || {
                let outcome = write();
                fold(&outcome);
                last();
            }),
            false => {
                let outcome = write();
                Box::new(move || {
                    fold(&outcome);
                    last();
                })
            }
        };
        match self.0 {
            Some(tx) => drop(tx.send(after)),
            None => after(),
        }
    }
}

/// What keeps the driver's drain waiting on a call until the call's task
/// ends: its in-flight permit, or, for a call settled in place, `tails`
/// read-locked, its permit freed while it settles.
pub(crate) enum Held {
    Permit { _permit: OwnedSemaphorePermit },
    Tails { _tails: OwnedRwLockReadGuard<()> },
}

/// How a call stands at its verdict.
pub(crate) struct CallEnd {
    /// The call's scenario failed.
    pub(crate) failed: bool,
    /// An exchange of its endpoints still awaits the SUT: a client transaction
    /// its final (RFC 3261 §17.1.2), a 2xx its ACK (§13.3.1.4).
    pub(crate) open: bool,
    /// The call records, so its RFC audit reads the recording.
    pub(crate) recorded: bool,
}

/// Hold the call when it failed, or did not fail with an exchange still
/// awaiting the SUT, releasing it in the background ([`release`]); a recorded
/// call of the latter settles in place instead: every such exchange runs to
/// its end, retransmitted until answered, so the audit that follows reads the
/// final or the ACK a retransmission draws after the verdict.
/// Any other call ends at once. A call that did not fail has what is queued
/// at its endpoints read before its audit ([`take_unread`]). `cut` ends the
/// release of a failed call, whatever it still awaits.
pub(crate) async fn hold(
    end: CallEnd,
    permit: OwnedSemaphorePermit,
    (tails, cut): (Arc<RwLock<()>>, &RunStop),
    net: Arc<MuxNetwork>,
    (caller, callees): (&Agent, &[(&str, Agent)]),
    quiesce: Duration,
) -> (Tail, Held) {
    let CallEnd { failed, open, recorded } = end;
    let (quiesce, cut) = match (failed, open, recorded) {
        (false, false, _) => {
            Box::pin(take_unread(caller, callees)).await;
            return (Tail(None), Held::Permit { _permit: permit });
        }
        (false, true, true) => {
            let held = tails.read_owned().await;
            drop(permit);
            net.peer_settled().await;
            Box::pin(take_unread(caller, callees)).await;
            return (Tail(None), Held::Tails { _tails: held });
        }
        (true, ..) => (quiesce, Some(cut.clone())),
        (false, true, false) => (Duration::ZERO, None),
    };
    let tail = release((tails, cut), net, caller, callees, quiesce).await;
    (tail, Held::Permit { _permit: permit })
}

/// Read what is queued at the call's endpoints, whose parties read them no
/// longer: a non-2xx final to an INVITE a party gave up on is ACKed there
/// (RFC 3261 §17.1.1.3).
async fn take_unread(caller: &Agent, callees: &[(&str, Agent)]) {
    for agent in callees.iter().map(|(_, agent)| agent).chain([caller]) {
        agent.sight_queued().await;
    }
}

/// Release a held call in the background, holding its endpoints until done
/// and `tails` read-locked meanwhile (the driver's drain write-locks it):
/// every exchange of its endpoints awaiting the SUT runs to its end, its
/// teardown CANCEL or BYE retransmitted until its final (RFC 3261 §17.1.2),
/// a 2xx until its ACK, while for `quiesce` its callee legs answer what the
/// SUT still sends them; then it runs what the returned [`Tail`] is handed.
/// A failed call has a `cut`, which ends its release once raised, and its
/// caller ACKs meanwhile the non-2xx final of an INVITE it gave up on
/// (§17.1.1.3).
async fn release(
    (tails, cut): (Arc<RwLock<()>>, Option<RunStop>),
    net: Arc<MuxNetwork>,
    caller: &Agent,
    callees: &[(&str, Agent)],
    quiesce: Duration,
) -> Tail {
    let (tail, then) = oneshot::channel::<After>();
    let held = tails.read_owned().await;
    let caller = caller.clone();
    let callees: Vec<Agent> = callees.iter().map(|(_, agent)| agent.clone()).collect();
    tokio::spawn(async move {
        let answer = async {
            if !quiesce.is_zero() {
                for agent in &callees {
                    agent.release_failed_call(quiesce).await;
                }
            }
        };
        let settled = async { tokio::join!(net.peer_settled(), answer) };
        match cut {
            Some(cut) => {
                let over = async {
                    tokio::select! {
                        _ = settled => {}
                        () = cut.stopped() => {}
                    }
                };
                caller.sight_while(over).await;
            }
            None => drop(settled.await),
        }
        if let Ok(then) = then.await {
            then();
        }
        drop((held, caller, callees));
    });
    Tail(Some(tail))
}

#[cfg(test)]
#[path = "hold_tests.rs"]
mod tests;
