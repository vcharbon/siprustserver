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
use super::session::DialogKey;
use super::state::{ObservedState, StateInner};
use crate::realcall::LostMessage;
use crate::rfc_timers::T1;
use crate::{ServerTxn, StepError};

/// What names an INVITE request: its Call-ID, From tag and CSeq number.
struct InviteId {
    call_id: String,
    from_tag: String,
    cseq: u32,
}

impl InviteId {
    fn of(txn: &ServerTxn) -> Self {
        let r = txn.request();
        InviteId {
            call_id: r.call_id().to_string(),
            from_tag: r.from().tag().unwrap_or_default().to_string(),
            cseq: r.cseq().seq(),
        }
    }

    fn names(&self, m: &LostMessage) -> bool {
        m.call_id == self.call_id && m.from_tag == self.from_tag && m.cseq == self.cseq
    }
}

/// The next round of re-rings: the INVITE the actor holds unanswered, how
/// many of its lost rings went again, and the earliest instant the round may
/// go, T1 after the last provisional sent on it.
pub(super) struct Round {
    invite: InviteId,
    rung: usize,
    at: Option<Instant>,
}

/// The INVITE the actor holds and has not answered: the one it may ring.
fn held_invite<'s>(st: &'s ActorState<'_>) -> Option<&'s ServerTxn> {
    st.held_silent
        .as_deref()
        .or(st.pending_answer.as_deref().map(|ta| &ta.uas))
        .or(st.held.as_deref())
}

/// The description a ring sent again under `tag` carries on the held INVITE,
/// its own tag where `tag` is empty: the one the lost ring carried.
fn ring_description(st: &mut ActorState<'_>, tag: &str) -> Option<String> {
    let txn = st
        .held_silent
        .as_deref_mut()
        .or(st.pending_answer.as_deref_mut().map(|ta| &mut ta.uas))
        .or(st.held.as_deref_mut())?;
    let dialog = DialogKey::of_uas(txn, (!tag.is_empty()).then_some(tag));
    let offer = txn.request().sdp().map(<[u8]>::to_vec);
    Some(st.answer_to(dialog, offer.as_deref()))
}

/// The next round on the held INVITE; `None` while the actor holds none.
pub(super) fn next(st: &ActorState<'_>) -> Option<Round> {
    let invite = InviteId::of(held_invite(st)?);
    let at = st.early_provisionals.last_sent().map(|sent| sent + T1);
    Some(Round { invite, rung: st.rerung, at })
}

/// The unreliable provisionals to `invite` that `role` sent and the loss
/// model dropped, in the order dropped.
fn lost_rings(s: &StateInner, role: &str, invite: &InviteId) -> Vec<LostMessage> {
    let ring = |m: &&LostMessage| {
        !m.inbound && !m.reliable && m.is_invite_response_in(101..200) && invite.names(m)
    };
    s.leg_ref(role).map_or_else(Vec::new, |l| l.lost().filter(ring).cloned().collect())
}

/// Until a ring of `role` on the round's INVITE beyond those already rung
/// again is lost and the round's instant has come; never without a round.
pub(super) async fn wait(obs: &ObservedState, role: &'static str, round: Option<&Round>) {
    let Some(Round { invite, rung, at }) = round else {
        return std::future::pending().await;
    };
    let far = Instant::now() + Duration::from_secs(3600);
    let lost = |s: &StateInner| lost_rings(s, role, invite).len() > *rung;
    let _ = await_pred(obs, "re_ring", lost, far).await;
    if let Some(at) = at {
        tokio::time::sleep_until(*at).await;
    }
}

/// One ring per early dialog among `lost`: the latest lost under each To-tag,
/// in the order the tags were first lost.
fn one_per_dialog(lost: &[LostMessage]) -> Vec<&LostMessage> {
    let mut rings: Vec<&LostMessage> = Vec::new();
    for ring in lost {
        match rings.iter_mut().find(|r| r.to_tag == ring.to_tag) {
            Some(r) => *r = ring,
            None => rings.push(ring),
        }
    }
    rings
}

/// Send the rings lost on the held INVITE since the last round again, one
/// per early dialog under the tag it carried.
pub(super) async fn fire(st: &mut ActorState<'_>) -> Result<(), StepError> {
    let Some(invite) = held_invite(st).map(InviteId::of) else { return Ok(()) };
    let lost: Vec<LostMessage> = st
        .obs
        .with_snapshot(|s| lost_rings(s, st.role, &invite).into_iter().skip(st.rerung).collect());
    let framing = st.media.framing();
    for ring in one_per_dialog(&lost) {
        let sdp = ring.sdp.then(|| ring_description(st, &ring.to_tag)).flatten();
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
        if let Some(sdp) = &sdp {
            r = r.framed(framing, sdp);
        }
        r.try_send().await?;
        st.early_provisionals.sent_again();
    }
    st.rerung += lost.len();
    Ok(())
}
