//! A caller's re-attempt: once its leg ended, the caller sends its INVITE
//! again on the call's Call-ID as a new transaction, under a new top-Via
//! branch and the CSeq and From tag its [`Reattempt`] names (RFC 3261
//! §8.1.3.5 asks this of a retry; any other re-emission on a used Call-ID is
//! a merged request to its receiver while the receiver remembers the first,
//! §8.2.2.2). The caller completes whatever answers it: a non-2xx final is
//! ACKed (§17.1.1.3), a 2xx ACKed then released by a BYE (§13.2.2.4, §15).
//!
//! An early re-attempt accepts any final. A late one goes past every window
//! in which the system may still hold the first call's identity, so it is a
//! new call: its final is the one the callee answers it with
//! ([`super::NewCall`]). The re-attempt holds the call's settle open from the
//! endpoint's start until its BYE's 200 arrives, or past its non-2xx final
//! as long as a copy of that final would say the ACK was lost: it runs on a
//! network that loses nothing, where any such copy fails it.

use std::time::Duration;

use tokio::time::Instant;

use sip_message::generators::InDialogMethod;
use sip_message::SipResponse;

use super::ledger::{ObligationKey, ObligationKind};
use super::pacing::Dwell;
use super::runner::ActorState;
use super::session::DialogKey;
use super::state::{LegPhase, Observation, ObservedState};
use crate::agent::Reemission;
use crate::{Agent, ClientInvite, StepError};

/// How long a re-attempted INVITE awaits its final, and its BYE its 200:
/// Timer B and Timer F over UDP, 64·T1 (RFC 3261 §17.1.1.2, §17.1.2.2).
const ANSWERED_WITHIN: Duration = Duration::from_secs(32);
/// How long past the ACK of a non-2xx final a copy of that final says the
/// ACK was lost: past the answerer's first two re-sends at T1 and 3·T1
/// (RFC 3261 §17.2.1) on a network that loses nothing.
const ACK_TAKEN_WITHIN: Duration = Duration::from_secs(2);
/// How often an endpoint owing a late re-attempt looks for every leg's end:
/// another party's end wakes it not.
const LOOK: Duration = Duration::from_secs(1);

/// The CSeq number of a re-attempt beside its first INVITE's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CseqShift {
    Same,
    Up(u32),
    Down(u32),
}

impl CseqShift {
    fn of(self, first: u32) -> u32 {
        match self {
            CseqShift::Same => first,
            CseqShift::Up(n) => first.saturating_add(n),
            CseqShift::Down(n) => first.saturating_sub(n),
        }
    }
}

/// How the callee a new call reaches answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewCallAnswer {
    /// A 2xx with its description.
    Accept,
    /// This non-2xx final.
    Refuse(u16),
}

impl NewCallAnswer {
    /// Whether the caller's final `status` is this answer.
    fn is(self, status: u16) -> bool {
        match self {
            NewCallAnswer::Accept => (200..300).contains(&status),
            NewCallAnswer::Refuse(code) => status == code,
        }
    }
}

/// How a callee takes the new call a re-attempt may open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewCall {
    pub answer: NewCallAnswer,
    /// The call's own INVITE never reaches the callee: the first it takes is
    /// the new call.
    pub unreached: bool,
}

/// A caller's re-attempt of its INVITE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reattempt {
    pub cseq: CseqShift,
    /// It takes a From tag of its own, else the first INVITE's.
    pub new_tag: bool,
    /// Its Via names this sent-by port, asking for `rport` (RFC 3581 §4).
    pub sent_by_port: Option<u16>,
    /// It leaves out the `Require` that drew the first INVITE's 420.
    pub drops_require: bool,
    /// How long past the caller's leg's end it goes, or for a late one past
    /// every leg's end.
    pub after: Duration,
    /// It is a new call, answered as `answer`.
    pub late: bool,
    pub answer: NewCallAnswer,
}

/// Where an endpoint's re-attempt stands.
enum Stage {
    Owed(Reattempt),
    Planned {
        re: Reattempt,
        at: Instant,
    },
    Inviting {
        re: Reattempt,
        inv: Box<ClientInvite>,
        branch: String,
        deadline: Instant,
    },
    Releasing {
        branch: String,
        bye: String,
        deadline: Instant,
    },
    /// A non-2xx final ACKed: a copy of it until `until` says the ACK never
    /// reached its sender (RFC 3261 §17.2.1).
    Acked {
        branch: String,
        until: Instant,
    },
}

/// One endpoint's re-attempt, if it owes one.
#[derive(Default)]
pub(super) struct Reattempts {
    stage: Option<Stage>,
}

/// The obligation key of an endpoint's re-attempt.
fn key(role: &'static str) -> ObligationKey {
    ObligationKey::new(role, ObligationKind::Reattempt, 0)
}

impl Reattempts {
    /// The re-attempt `agent` owes under `role`, whose obligation opens now
    /// on `obs`; its agent keeps the INVITE it re-emits from now on.
    pub(super) fn new(
        re: Option<Reattempt>,
        role: &'static str,
        obs: &ObservedState,
        agent: &Agent,
    ) -> Self {
        let Some(re) = re else { return Self::default() };
        agent.keep_for_copy();
        let detail = "re-attempt awaiting its end".to_string();
        obs.record(Observation::RequestSent { key: key(role), detail }, Instant::now());
        Self { stage: Some(Stage::Owed(re)) }
    }
}

/// Close the endpoint's re-attempt.
fn close(st: &mut ActorState<'_>) {
    st.reattempts.stage = None;
    st.obs.record(Observation::ResponseObserved { key: key(st.role) }, Instant::now());
}

/// Whether the re-attempt's wait may start: the caller's leg ended, or for a
/// late one every leg.
fn ended(st: &ActorState<'_>, late: bool) -> bool {
    st.obs.with_snapshot(|s| match late {
        true => s.all_terminated(),
        false => s.leg(st.role).phase() == LegPhase::Terminated || s.all_terminated(),
    })
}

/// When the endpoint next acts on its re-attempt: its send, or the end of
/// the wait for an answer, each stated as a dwell and restated once the leg
/// ended; before the end it waits for, its next look.
pub(super) fn due(st: &mut ActorState<'_>) -> Option<Instant> {
    if let Some(Stage::Owed(re)) = st.reattempts.stage {
        if !ended(st, re.late) {
            return Some(Instant::now() + LOOK);
        }
        let at = Instant::now() + re.after;
        st.reattempts.stage = Some(Stage::Planned { re, at });
    }
    let (next, held) = match st.reattempts.stage.as_ref()? {
        Stage::Owed(_) => return Some(Instant::now() + LOOK),
        Stage::Planned { at, .. } => (*at, *at + ANSWERED_WITHIN),
        Stage::Inviting { deadline: end, .. }
        | Stage::Releasing { deadline: end, .. }
        | Stage::Acked { until: end, .. } => (*end, *end),
    };
    st.obs.pacing.dwell_until(st.role, Dwell::Reattempt, held);
    Some(next)
}

/// Send the re-attempt once due; fail it once its answer is overdue.
pub(super) async fn fire(st: &mut ActorState<'_>) -> Result<(), StepError> {
    let now = Instant::now();
    match st.reattempts.stage.take() {
        Some(Stage::Planned { re, at }) if at <= now => send(st, re).await,
        Some(Stage::Inviting { deadline, .. }) if deadline <= now => {
            Err(StepError::timeout(st.role, Some(ANSWERED_WITHIN), "a final to the re-attempt"))
        }
        Some(Stage::Releasing { deadline, .. }) if deadline <= now => Err(StepError::timeout(
            st.role,
            Some(ANSWERED_WITHIN),
            "the 200 to the re-attempt's BYE",
        )),
        Some(Stage::Acked { until, .. }) if until <= now => {
            close(st);
            Ok(())
        }
        other => {
            st.reattempts.stage = other;
            Ok(())
        }
    }
}

/// Re-emit the INVITE the endpoint kept as `re` says; with none kept, the
/// call gave it nothing to re-attempt.
async fn send(st: &mut ActorState<'_>, re: Reattempt) -> Result<(), StepError> {
    let Some(image) = st.agent.kept().invite else {
        close(st);
        return Ok(());
    };
    let how = Reemission {
        cseq: re.cseq.of(image.cseq),
        new_tag: re.new_tag,
        sent_by_port: re.sent_by_port,
        drops_require: re.drops_require,
    };
    let inv = ClientInvite::try_reemit(&st.agent, &image, how).await?;
    if let Some(endpoint) = &st.endpoint {
        endpoint.own_dialog(inv.call_id());
    }
    let branch = inv.branch();
    let deadline = Instant::now() + ANSWERED_WITHIN;
    st.reattempts.stage = Some(Stage::Inviting { re, inv: Box::new(inv), branch, deadline });
    Ok(())
}

/// Whether `resp` answers the re-attempt's INVITE or its BYE, taking it when
/// it does: a final completes the INVITE, a 2xx's dialog is released, and a
/// BYE's 200 closes the re-attempt. A late re-attempt's final other than its
/// callee's answer, and a BYE's final other than 2xx, fail.
pub(super) async fn answered(
    st: &mut ActorState<'_>,
    resp: &SipResponse,
) -> Result<bool, StepError> {
    let branch = resp.top_via().branch().map(str::to_string);
    match st.reattempts.stage.take() {
        Some(Stage::Inviting { re, mut inv, branch: ours, deadline })
            if branch.as_deref() == Some(ours.as_str()) =>
        {
            let status = resp.status();
            if status < 200 {
                inv.absorb_response(resp).await?;
                st.reattempts.stage = Some(Stage::Inviting { re, inv, branch: ours, deadline });
                return Ok(true);
            }
            judge(st.role, re, status)?;
            if status >= 300 {
                inv.absorb_response(resp).await?;
                let until = Instant::now() + ACK_TAKEN_WITHIN;
                st.reattempts.stage = Some(Stage::Acked { branch: ours, until });
                return Ok(true);
            }
            release(st, &mut inv, resp, ours).await?;
            Ok(true)
        }
        Some(Stage::Acked { branch: ours, .. }) if branch.as_deref() == Some(ours.as_str()) => {
            let detail =
                format!("the re-attempt's {} came again: its ACK never reached it", resp.status());
            Err(StepError::UnexpectedKind { who: st.role.to_string(), detail })
        }
        Some(Stage::Releasing { branch: invite, bye, deadline }) => {
            let ours = |b: &str| b == invite || b == bye;
            if !branch.as_deref().is_some_and(ours) {
                st.reattempts.stage = Some(Stage::Releasing { branch: invite, bye, deadline });
                return Ok(false);
            }
            let bye_final = resp.cseq().method() == "BYE" && resp.status() >= 200;
            if !bye_final {
                st.reattempts.stage = Some(Stage::Releasing { branch: invite, bye, deadline });
                return Ok(true);
            }
            if !(200..300).contains(&resp.status()) {
                return Err(StepError::WrongStatus {
                    who: st.role.to_string(),
                    expected: 200,
                    got: resp.status(),
                    reason: format!("the re-attempt's BYE: {}", resp.reason()),
                });
            }
            close(st);
            Ok(true)
        }
        other => {
            st.reattempts.stage = other;
            Ok(false)
        }
    }
}

/// ACK the 2xx `resp` to the re-attempted `inv`, its answer in the ACK where
/// the 2xx made the offer (RFC 3264 §5), then BYE the dialog it confirmed.
async fn release(
    st: &mut ActorState<'_>,
    inv: &mut ClientInvite,
    resp: &SipResponse,
    invite: String,
) -> Result<(), StepError> {
    inv.absorb_response(resp).await?;
    let offer = resp.sdp().filter(|_| !inv.offered()).map(<[u8]>::to_vec);
    let answer = offer.map(|offer| {
        let dialog = DialogKey::of(inv.local_tag(), resp.to().tag().unwrap_or_default());
        st.answer_to(dialog, Some(&offer))
    });
    let body = answer.unwrap_or_default();
    let (mut dialog, sent) = inv.ack_typed_reporting(None, body.as_bytes(), &[]).await;
    sent?;
    let (_, bye) = dialog.send_request(InDialogMethod::Bye).try_send_with_request().await?;
    let bye = bye.top_via().branch().unwrap_or_default().to_string();
    let deadline = Instant::now() + ANSWERED_WITHIN;
    st.reattempts.stage = Some(Stage::Releasing { branch: invite, bye, deadline });
    Ok(())
}

/// The verdict on the final `status` a re-attempt `re` drew: an early one
/// takes any; a late one is a new call, answered as its callee answers.
fn judge(role: &str, re: Reattempt, status: u16) -> Result<(), StepError> {
    if !re.late || re.answer.is(status) {
        return Ok(());
    }
    let expected = match re.answer {
        NewCallAnswer::Accept => 200,
        NewCallAnswer::Refuse(code) => code,
    };
    Err(StepError::WrongStatus {
        who: role.to_string(),
        expected,
        got: status,
        reason: "a late re-attempt is a new call, answered by its callee".to_string(),
    })
}
