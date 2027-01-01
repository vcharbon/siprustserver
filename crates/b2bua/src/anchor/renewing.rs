//! The renewal of the keys of one side of a call's session ([`Renew`]),
//! awaited by its call at most the bound of an opening. The session's
//! commands are held in the queue from before the renewal is asked until it
//! settles: what was stated under the old keys is dropped, and one in flight
//! is waited for within the same bound. A renewal shares the breaker of the
//! openings and is refused at once while that is open. One not answered in
//! time is awaited on, off the call, as a missed opening is: granted, its
//! session is released by name, since its keys reach nobody; refused or given
//! up, it is released only where its call released it, as the renewal may have
//! brought it back.

use std::sync::Arc;
use std::time::Duration;

use b2bua_core::anchor::{renewed, session_name, Renewal};
use call::Call;
use tokio::time::Instant;

use super::breaker::OpenBreaker;
use super::opening::{await_late, BREAKER_OPEN};
use super::queue::CommandQueue;
use super::relay::{WorkerRelay, MISKEYED, UNSECURED};
use super::{AnchorPort, AnchorRefused, OurKey, RelayKey, Renew};

/// Why a renewal is refused while a command of its session is in flight.
const STILL_SENDING: &str = "the relay did not answer the session's last command in time";
/// Why a renewal its wait ran out on is refused.
const UNANSWERED: &str = "the relay did not answer the renewal in time";

impl WorkerRelay {
    /// Have the relay renew the keys `owed` of `call`'s session, which then
    /// holds the new ones by their handles. Each key granted must be one the
    /// session never held; refused, `call` is left as it is.
    pub(crate) async fn renew(&self, call: &mut Call, owed: &Renewal) -> Result<(), AnchorRefused> {
        let (side, security) = (owed.side, owed.security.clone());
        let renew = Renew { session: session_name(call).to_string(), side, security };
        let granted = self.renewed_keys(&renew).await;
        self.queue().count_renewal(owed.cause, granted.is_ok());
        let ours = granted.inspect_err(|why| {
            tracing::warn!(call_ref = %call.call_ref, %why, "the keys of a side were not renewed");
        })?;
        renewed(call, owed, ours);
        Ok(())
    }

    async fn renewed_keys(&self, renew: &Renew) -> Result<Vec<OurKey>, AnchorRefused> {
        let refused = |why: &str| AnchorRefused(why.to_string());
        let Some(table) = self.keys() else { return Err(refused(UNSECURED)) };
        let bound = self.bounds().open;
        let keys = ask(self.port(), self.queue(), self.breaker(), bound, renew.clone()).await?;
        let known = |key: &RelayKey| table.holds(&renew.session, &key.key);
        if !renew.keyed_by(&keys) || keys.iter().any(known) {
            return Err(refused(MISKEYED));
        }
        let suites = renew.security.suites().unwrap_or_default();
        Ok(table.grant_all(&renew.session, renew.side, suites, &keys))
    }
}

/// Ask `port` for `renew`, waiting at most `bound` (see the module doc).
async fn ask(
    port: &Arc<dyn AnchorPort>,
    queue: &Arc<CommandQueue>,
    breaker: &OpenBreaker,
    bound: Duration,
    renew: Renew,
) -> Result<Vec<RelayKey>, AnchorRefused> {
    let refused = |why: &str| AnchorRefused(why.to_string());
    let deadline = sip_clock::deadline::after(Instant::now(), bound);
    let name = renew.session.clone();
    let hold = queue.hold(&name);
    if tokio::time::timeout_at(deadline, hold.quiet()).await.is_err() {
        return Err(refused(STILL_SENDING));
    }
    let Some(attempt) = breaker.attempt(Instant::now()) else {
        return Err(refused(BREAKER_OPEN));
    };
    let mut renewing = Box::pin({
        let port = port.clone();
        async move { port.renew(&renew).await }
    });
    match tokio::time::timeout_at(deadline, &mut renewing).await {
        Ok(answer) => {
            attempt.answered();
            answer
        }
        Err(_) => {
            attempt.missed(Instant::now());
            await_late(queue.late_open(&name), name, renewing);
            Err(refused(UNANSWERED))
        }
    }
}

#[cfg(test)]
mod tests;
