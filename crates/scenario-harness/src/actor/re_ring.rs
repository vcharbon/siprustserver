//! A ringing callee rings again when the loss model dropped an unreliable
//! provisional it sent: RFC 3261 §13.3.1.1 lets a UAS send further
//! provisionals, and a system under test that never learns the callee rings
//! cannot arm the no-answer timer its first 18x starts. A reliable
//! provisional is the retransmit engine's to re-send. A ring goes again no
//! sooner than T1 after the previous ring on the INVITE (RFC 3261 §17).

use std::time::Duration;

use tokio::time::Instant;

use super::barrier::await_pred;
use super::framing::CarriesBody;
use super::runner::ActorState;
use super::settle::T1;
use super::state::{ObservedState, StateInner};
use crate::realcall::LostMessage;
use crate::StepError;

/// The unreliable provisionals to its INVITE that `role` sent and the loss
/// model dropped, in the order dropped.
fn lost_rings(s: &StateInner, role: &str) -> Vec<LostMessage> {
    let ring = |m: &&LostMessage| !m.inbound && !m.reliable && m.is_invite_response_in(101..200);
    s.leg_ref(role).map_or_else(Vec::new, |l| l.lost().filter(ring).cloned().collect())
}

/// Whether the actor holds an INVITE it has not answered: one it may ring.
pub(super) fn armed(st: &ActorState<'_>) -> bool {
    st.held_silent.is_some() || st.pending_answer.is_some() || st.held.is_some()
}

/// The earliest instant a re-ring may go: T1 after the last provisional the
/// actor sent on its INVITE.
pub(super) fn due(st: &ActorState<'_>) -> Option<Instant> {
    st.early_provisionals.last_sent().map(|sent| sent + T1)
}

/// Until a ring of `role` beyond the first `rung` is lost and `at` has come.
pub(super) async fn wait(
    obs: &ObservedState,
    role: &'static str,
    rung: usize,
    at: Option<Instant>,
) {
    let far = Instant::now() + Duration::from_secs(3600);
    let _ = await_pred(obs, "re_ring", move |s| lost_rings(s, role).len() > rung, far).await;
    if let Some(at) = at {
        tokio::time::sleep_until(at).await;
    }
}

/// One ring per early dialog among `lost`: the latest lost under each To-tag,
/// in the order the tags were first lost.
fn round(lost: &[LostMessage]) -> Vec<&LostMessage> {
    let mut round: Vec<&LostMessage> = Vec::new();
    for ring in lost {
        match round.iter_mut().find(|r| r.to_tag == ring.to_tag) {
            Some(r) => *r = ring,
            None => round.push(ring),
        }
    }
    round
}

/// Send the rings lost since the last round again on the held INVITE, one
/// per early dialog under the tag it carried.
pub(super) async fn fire(st: &mut ActorState<'_>) -> Result<(), StepError> {
    let lost: Vec<LostMessage> =
        st.obs.with_snapshot(|s| lost_rings(s, st.role).into_iter().skip(st.rerung).collect());
    let sdp = st.answer_body();
    let framing = st.media.framing();
    for ring in round(&lost) {
        let txn = st
            .held_silent
            .as_deref_mut()
            .or(st.pending_answer.as_deref_mut().map(|ta| &mut ta.uas))
            .or(st.held.as_deref_mut());
        let Some(txn) = txn else { break };
        let mut r = txn.respond(ring.status.unwrap_or(180), "Ringing");
        if !ring.to_tag.is_empty() {
            r = r.with_to_tag(&ring.to_tag);
        }
        if ring.sdp {
            r = r.framed(framing, sdp);
        }
        r.try_send().await?;
        st.early_provisionals.sent_again();
    }
    st.rerung += lost.len();
    Ok(())
}
