//! The bound on a recv loop that only panics (ADR-0051 §5): it serves nothing while its probes
//! may read it idle, so [`PanicRun`] ends it, for its process to restart.

use std::collections::HashSet;
use std::panic::resume_unwind;
use std::time::Duration;

use sip_txn::timers::TIMER_F;
use tokio::time::Instant;

use super::handling::Handled;

/// The calls in a row whose message panicked that end the loop. A call counts at most
/// twice however many of its legs and messages panic, by the Call-ID of the INVITE that opens it
/// and as its worker states it, so no call ends the loop the others share; few enough that a loop
/// broken under traffic ends within seconds.
const FATAL_CALLS_IN_A_ROW: usize = 32;

/// How far apart two panics of one run are at most, 64·T1: every copy of the message that drew
/// the first is spent by then (RFC 3261 §17.1.1.2, §17.1.2.2).
const RUN_SPACING: Duration = Duration::from_millis(TIMER_F);

/// The calls whose message the loop panicked on since it last served another
/// ([`call_in_the_run`](super::ProxyCore::call_in_the_run)), each panic at most
/// [`RUN_SPACING`] behind the one before. What no call reads of counts as one, and so do all
/// OPTIONS. A message served of a call outside the run ends it. What reaches a loop that serves
/// no other call leaves it as it stands: the rest of a call of the run, the ACK of its refusal
/// among it, and what is of no call ([`Handled::Taken`]).
#[derive(Default)]
pub(super) struct PanicRun {
    calls: HashSet<Option<String>>,
    last: Option<Instant>,
}

impl PanicRun {
    /// Note how a message's handling ended, a message of the call `call` reads; the panic that
    /// makes the run [`FATAL_CALLS_IN_A_ROW`] long goes on.
    pub(super) fn note(&mut self, handled: Handled, call: impl FnOnce() -> Option<String>) {
        let (panic, call) = match handled {
            Handled::Served => {
                if !self.calls.is_empty() && !self.calls.contains(&call()) {
                    self.calls.clear();
                }
                return;
            }
            Handled::Taken => return,
            Handled::Panicked { panic, call } => (panic, call),
        };
        let now = Instant::now();
        if self.last.is_some_and(|last| now.duration_since(last) > RUN_SPACING) {
            self.calls.clear();
        }
        self.last = Some(now);
        self.calls.insert(call);
        if self.calls.len() >= FATAL_CALLS_IN_A_ROW {
            tracing::error!(
                calls_in_a_row = self.calls.len(),
                "the recv shard only panics: it ends"
            );
            resume_unwind(panic);
        }
    }
}
