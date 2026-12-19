//! The [`Disposition::Held`](super::Disposition::Held) callee: an initial
//! INVITE no policy answers. Its goals ring it ([`ring`]), send requests on
//! its early dialogs ([`callee_early_request`]) and answer or reject it
//! ([`answer_held`], [`reject_held`]); [`answer_ready`], [`reject_ready`] and
//! [`early_request_ready`] are the goal-arm gates that keep those steps RFC
//! 3262 compliant (the reject's gate is stricter than RFC 3262 asks).

use tokio::time::Instant;

use sip_message::generators::InDialogMethod;

use super::answer::{answer_initial_invite, reject_initial, ForkAnswer};
use super::endpoint::ForkWinner;
use super::framing::CarriesBody;
use super::goals::GoalStep;
use super::ledger::{ObligationKey, ObligationKind};
use super::offer_rounds::Round;
use super::provisional::{final_ready, provisional_ready, reliable_allowed};
use super::runner::ActorState;
use super::session::DialogKey;
use super::state::Observation;
use crate::{ServerTxn, StepError};

/// Hold a fresh initial INVITE for the goals: `100 Trying` at once, since
/// the goals may ring it after more than 200 ms (RFC 3261 §17.2.1).
pub(super) async fn hold_initial(
    st: &mut ActorState<'_>,
    mut uas: ServerTxn,
) -> Result<(), StepError> {
    uas.respond(100, "Trying").try_send().await?;
    st.obs.record(Observation::LegEarly { leg: st.role }, Instant::now());
    st.unpracked.clear();
    st.trains.reset();
    st.offers.reset();
    st.early_dialogs.clear();
    st.held = Some(Box::new(uas));
    Ok(())
}

/// The local tag a provisional under `fork` carries: the fork's tag, or the
/// transaction's own (minted by its first provisional).
pub(super) fn early_tag(txn: &ServerTxn, fork: Option<&str>) -> String {
    match fork {
        Some(tag) => tag.to_string(),
        None => txn.dialog().local_tag().to_string(),
    }
}

/// `GoalStep::Ring`: one provisional per fork tag, or one under the
/// transaction's own tag; a reliable one, only where the INVITE allows it
/// (RFC 3262 §3), awaits its PRACK.
pub(super) async fn ring(
    st: &mut ActorState<'_>,
    forks: &'static [&'static str],
    reliable: bool,
) -> Result<(), StepError> {
    let framing = st.media.framing();
    let Some(txn) = st.held.as_mut() else {
        return Err(no_held_invite(st.role, "Ring"));
    };
    let offered = txn.request().sdp().is_some();
    let reliable = reliable && reliable_allowed(txn);
    let tags: Vec<Option<&'static str>> =
        if forks.is_empty() { vec![None] } else { forks.iter().copied().map(Some).collect() };
    for fork in tags {
        let sdp = if reliable { st.held_answer(fork) } else { None };
        let Some(txn) = st.held.as_mut() else { break };
        let mut r = if let Some(sdp) = &sdp {
            let key = fork.unwrap_or_default();
            st.offers.provisional_carries(offered, key, true, true);
            txn.respond(183, "Session Progress").reliable(1).framed(framing, sdp)
        } else {
            txn.respond(180, "Ringing")
        };
        if let Some(tag) = fork {
            r = r.with_to_tag(tag);
        }
        r.try_send().await?;
        let tag = early_tag(txn, fork);
        st.early_provisionals.sent(fork.map(str::to_string).unwrap_or_default());
        if reliable {
            st.trains.note_sent(&tag, 1, true);
            st.unpracked.entry(tag).or_insert_with(Instant::now);
        }
    }
    // A non-2xx final of a forked transaction is one rung fork's, as the
    // forking proxy forwards one branch's final (RFC 3261 §16.7): the first's.
    if let (Some(first), Some(txn)) = (forks.first(), st.held.as_mut()) {
        txn.adopt_to_tag(first);
    }
    st.obs.record(Observation::LegEarly { leg: st.role }, Instant::now());
    Ok(())
}

/// Whether a held-INVITE step may fire: each waits for what RFC 3262 §3 asks
/// of it, and a renegotiation of our own waits while the peer's is in
/// progress ([`super::answers::may_renegotiate`]). Any other step is not gated
/// here.
pub(super) fn held_step_ready(st: &ActorState<'_>, step: &GoalStep) -> bool {
    match step {
        GoalStep::Ring { .. } => ring_ready(st),
        GoalStep::Answer { winner, loser_late_200 } => answer_ready(st, *winner, *loser_late_200),
        GoalStep::Reject { .. } => reject_ready(st),
        GoalStep::Provisional(p) => provisional_ready(st, p),
        GoalStep::Final(f) => final_ready(st, f),
        GoalStep::Reinvite | GoalStep::Update | GoalStep::Reoffer { .. } => {
            super::answers::may_renegotiate(st)
        }
        _ => true,
    }
}

/// Whether `GoalStep::Ring` may fire: the INVITE it rings has arrived.
fn ring_ready(st: &ActorState<'_>) -> bool {
    st.held.is_some()
}

/// Whether `GoalStep::Answer { winner, loser_late_200 }` may fire: the INVITE
/// is held and the answering early dialog's reliable provisional is PRACKed,
/// every fork's for an unrung winner, and the late loser's too.
fn answer_ready(
    st: &ActorState<'_>,
    winner: Option<ForkWinner>,
    loser_late_200: Option<&'static str>,
) -> bool {
    if st.held.is_none() || loser_late_200.is_some_and(|l| st.unpracked.contains_key(l)) {
        return false;
    }
    match winner {
        Some(ForkWinner::Tag(tag)) => !st.unpracked.contains_key(tag),
        Some(ForkWinner::Unrung) | None => st.unpracked.is_empty(),
    }
}

/// `GoalStep::Answer`: `200` + SDP on the held INVITE under `winner`, then
/// the late loser's `200`. A loser that is the winner, or that never rang, is
/// refused.
pub(super) async fn answer_held(
    st: &mut ActorState<'_>,
    winner: Option<ForkWinner>,
    loser_late_200: Option<&'static str>,
) -> Result<(), StepError> {
    if let Some(loser) = loser_late_200 {
        let rang = st.early_provisionals.rang(loser);
        if !rang || winner == Some(ForkWinner::Tag(loser)) {
            return Err(StepError::UnexpectedKind {
                who: st.role.to_string(),
                detail: format!("Answer goal's late 200 under {loser}, not a rung, losing fork"),
            });
        }
    }
    let Some(txn) = st.held.take().map(|t| *t) else {
        return Err(no_held_invite(st.role, "Answer"));
    };
    let fork =
        winner.map(|winner| ForkAnswer { winner, loser_late_200, unpracked: Default::default() });
    answer_initial_invite(st, txn, fork).await
}

/// Whether `GoalStep::Reject` may fire: the INVITE is held and every reliable
/// provisional it drew is PRACKed.
fn reject_ready(st: &ActorState<'_>) -> bool {
    st.held.is_some() && st.unpracked.is_empty()
}

/// `GoalStep::Reject`: the non-2xx final `status` on the held INVITE, which
/// ends the leg and awaits its hop-ACK.
pub(super) async fn reject_held(
    st: &mut ActorState<'_>,
    status: u16,
    retry_after: Option<u32>,
) -> Result<(), StepError> {
    if status < 300 {
        return Err(StepError::UnexpectedKind {
            who: st.role.to_string(),
            detail: format!("Reject goal with the non-final-error status {status}"),
        });
    }
    let Some(txn) = st.held.take().map(|t| *t) else {
        return Err(no_held_invite(st.role, "Reject"));
    };
    reject_initial(st, txn, status, retry_after).await
}

/// Whether a callee's `GoalStep::EarlyRequest` on `fork` may fire: the
/// INVITE is held and a PRACK reached that early dialog, so the caller holds
/// it (RFC 3262 §3, RFC 3311 §5.1); a later reliable provisional's PRACK may
/// still be in flight.
pub(super) fn early_request_ready(st: &ActorState<'_>, fork: Option<&str>) -> bool {
    st.held.as_ref().is_some_and(|txn| {
        let tag = early_tag(txn, fork);
        st.trains.pracked.contains(&tag) || !st.unpracked.contains_key(&tag)
    })
}

/// A callee's request on the early dialog of `fork` of its held INVITE. The
/// dialog is formed once per tag and kept, so its CSeq runs on across
/// requests and into the dialog the 2xx confirms (RFC 3261 §12.2.1.1).
pub(super) async fn callee_early_request(
    st: &mut ActorState<'_>,
    method: InDialogMethod,
    fork: Option<&'static str>,
) -> Result<(), StepError> {
    let now = Instant::now();
    let framing = st.media.framing();
    let Some(txn) = st.held.as_mut() else {
        return Err(no_held_invite(st.role, "EarlyRequest"));
    };
    let tag = early_tag(txn, fork);
    if method == InDialogMethod::Update {
        st.early_update_fork = fork;
    }
    let Some(txn) = st.held.as_ref() else {
        return Err(no_held_invite(st.role, "EarlyRequest"));
    };
    let session = DialogKey::of(txn.request().from().tag().unwrap_or_default(), &tag);
    let offer = (method == InDialogMethod::Update).then(|| st.reoffer(session, crate::ANSWER_SDP));
    let Some(txn) = st.held.as_mut() else {
        return Err(no_held_invite(st.role, "EarlyRequest"));
    };
    let dialog = st.early_dialogs.entry(tag.clone()).or_insert_with(|| {
        if fork.is_some() {
            txn.adopt_to_tag(&tag);
        }
        txn.dialog()
    });
    let mut req = dialog.send_request(method);
    if let Some(offer) = &offer {
        req = req.framed(framing, offer);
    }
    let (_txn, request) = req.try_send_with_request().await?;
    let cseq = request.cseq().seq();
    let kind =
        ObligationKind::from_cseq_method(method.as_str()).unwrap_or(ObligationKind::InDialog);
    if method == InDialogMethod::Update {
        let rode = DialogKey::of_message(request.from().tag(), request.to().tag());
        st.rounds.open(rode, Round::Update, cseq);
    }
    st.obs.record(
        Observation::RequestSent {
            key: ObligationKey::on_dialog(
                st.role,
                kind,
                cseq,
                request.to().tag().unwrap_or_default(),
            ),
            detail: format!("early {} awaiting 2xx", method.as_str()),
        },
        now,
    );
    Ok(())
}

/// The fail-fast error of a held-INVITE goal with no held INVITE.
fn no_held_invite(role: &str, step: &str) -> StepError {
    StepError::UnexpectedKind {
        who: role.to_string(),
        detail: format!("{step} goal with no held initial INVITE"),
    }
}
