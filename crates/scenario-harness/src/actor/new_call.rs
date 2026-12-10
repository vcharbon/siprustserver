//! A callee's new call: an initial INVITE that reaches it once its own
//! call's leg ended, under a From tag other than its call's, or at all where
//! its call never reaches it ([`NewCall::unreached`]), is another call on
//! its own dialog (RFC 3261 §12.1.1), answered as its [`NewCallAnswer`] says
//! and never folded into the leg's observations. A caller's re-attempt the
//! system routes anew draws it ([`super::Reattempt`]).
//!
//! The callee answers a 2xx with its description, takes the ACK, and answers
//! the BYE 200 (§15.1.2); or it refuses and awaits the hop-ACK (§17.2.1).
//! The call's obligation stays open until then.

use tokio::time::Instant;

use super::ledger::{ObligationKey, ObligationKind};
use super::reattempt::{NewCall, NewCallAnswer};
use super::runner::{ActorState, PendingRejectAck};
use super::state::{LegPhase, Observation};
use crate::agent::top_via_branch;
use crate::{ServerTxn, StepError};

/// A callee's new calls: how it takes one, the From tag of its own call's
/// INVITE, and the new call it took, by Call-ID and the caller's From tag.
#[derive(Default)]
pub(super) struct NewCalls {
    plan: Option<NewCall>,
    first_from: Option<String>,
    taken: Option<(String, String)>,
}

impl NewCalls {
    pub(super) fn new(plan: Option<NewCall>) -> Self {
        Self { plan, ..Self::default() }
    }
}

/// The obligation key of an endpoint's new call: apart from its own
/// re-attempt's.
fn key(role: &'static str) -> ObligationKey {
    ObligationKey::new(role, ObligationKind::Reattempt, 1)
}

/// Take the initial INVITE `uas` when it opens a new call, answering it;
/// hand it back otherwise.
pub(super) async fn take(
    st: &mut ActorState<'_>,
    mut uas: ServerTxn,
) -> Result<Option<ServerTxn>, StepError> {
    let Some(NewCall { answer, unreached }) = st.new_calls.plan else { return Ok(Some(uas)) };
    let from = uas.request().from().tag().unwrap_or_default().to_string();
    let first = st.new_calls.first_from.get_or_insert_with(|| from.clone()).clone();
    let ended = st.obs.with_snapshot(|s| s.leg(st.role).phase() == LegPhase::Terminated);
    if !unreached && !ended && from == first {
        return Ok(Some(uas));
    }
    if st.new_calls.taken.is_some() {
        let detail = "a second new call reached the callee".to_string();
        return Err(StepError::UnexpectedKind { who: st.role.to_string(), detail });
    }
    st.new_calls.taken = Some((uas.request().call_id().to_string(), from));
    let detail = "new call awaiting its end".to_string();
    st.obs.record(Observation::RequestSent { key: key(st.role), detail }, Instant::now());
    match answer {
        NewCallAnswer::Accept => {
            let sdp = st.uas_answer(&mut uas, None);
            uas.respond(200, "OK").with_sdp(&sdp).try_send().await?;
        }
        NewCallAnswer::Refuse(code) => {
            uas.respond(code, reason(code)).try_send().await?;
            let call_id = uas.request().call_id().to_string();
            let branch = top_via_branch(uas.request()).unwrap_or_default();
            st.pending_reject_acks.push(PendingRejectAck { key: key(st.role), call_id, branch });
        }
    }
    Ok(None)
}

/// The reason phrase of a refusal (RFC 3261 §21).
fn reason(code: u16) -> &'static str {
    match code {
        480 => "Temporarily Unavailable",
        486 => "Busy Here",
        603 => "Decline",
        _ => "Refused",
    }
}

/// Take the request `uas` when it rides the new call: its ACK is absorbed,
/// its BYE answered 200 and the call closed, any other request fails. Hand
/// it back otherwise.
pub(super) async fn in_dialog(
    st: &mut ActorState<'_>,
    mut uas: ServerTxn,
) -> Result<Option<ServerTxn>, StepError> {
    let Some((call_id, from)) = &st.new_calls.taken else { return Ok(Some(uas)) };
    let req = uas.request();
    let ours = req.call_id().as_str() == call_id && req.from().tag() == Some(from.as_str());
    if !ours {
        return Ok(Some(uas));
    }
    match req.method().as_str() {
        "ACK" => {}
        "BYE" => {
            uas.respond(200, "OK").try_send().await?;
            st.obs.record(Observation::ResponseObserved { key: key(st.role) }, Instant::now());
        }
        other => {
            let detail = format!("a {other} on the new call, which the callee only ends");
            return Err(StepError::UnexpectedKind { who: st.role.to_string(), detail });
        }
    }
    Ok(None)
}
