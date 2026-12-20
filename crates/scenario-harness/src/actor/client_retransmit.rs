//! The leg's transaction layer over the unreliable transport, driven by its
//! own reactor arm during the call (past the scenario's last step, on a
//! fabric that runs a loss model, by
//! [`Harness::serve_parties_until`](crate::Harness::serve_parties_until)).
//! Every request but ACK goes again until it is answered:
//! an INVITE on Timer A until any response, any other request on Timer E
//! until its final (RFC 3261 §17.1.1.2, §17.1.2.2). Every final to an INVITE
//! goes again until its ACK (§13.3.1.4, §17.2.1), every reliable provisional
//! until its PRACK or the INVITE's final (RFC 3262 §3). Each is given up at
//! 64·T1. The
//! ladders live with the endpoint ([`crate::absorption::Absorption`]); an
//! endpoint playing a peer that never retransmits opts out
//! ([`Agent::silence_retransmissions`](crate::Agent::silence_retransmissions)).

use tokio::time::Instant;

use super::react::react_queued;
use super::runner::ActorState;
use super::shared_endpoint::Inbox;
use crate::StepError;

impl ActorState<'_> {
    /// When the leg next owes a retransmission.
    pub(super) fn retransmit_due(&self) -> Option<Instant> {
        self.agent.next_due()
    }
}

/// Park until `at` (or forever if none).
pub(super) async fn wait(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Send again every datagram whose timer is due, once the inbound already
/// queued is handled: a final delivered before the rung ends its request's
/// ladder (RFC 3261 §17.1.1.2, §17.1.2.2), and a PRACK its reliable
/// provisional's (RFC 3262 §3).
pub(super) async fn fire(st: &mut ActorState<'_>, inbox: &mut Inbox) -> Result<(), StepError> {
    react_queued(st, inbox, |_| true).await?;
    st.agent.send_due().await;
    Ok(())
}
