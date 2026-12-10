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
//! ([`super::NewCall`]); the caller completes the exchange before it fails
//! one. The re-attempt holds the call's settle open from the endpoint's
//! start until its non-2xx final, or its BYE's 200, arrives.

use std::time::Duration;

use sip_message::generators::InDialogMethod;
use sip_message::SipResponse;
use tokio::time::Instant;

use super::{close, ended, unsent, End, Expect, Next, REATTEMPT};
use crate::actor::runner::ActorState;
use crate::actor::session::DialogKey;
use crate::agent::Reemission;
use crate::{ClientInvite, StepError};

/// How long a re-attempted INVITE awaits its final, and its BYE its 200:
/// Timer B and Timer F (RFC 3261 §17.1.1.2, §17.1.2.2).
const ANSWERED_WITHIN: Duration = crate::rfc_timers::SIXTY_FOUR_T1;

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

impl Reattempt {
    /// The rule a re-attempt breaks on its INVITE: its CSeq, whatever its
    /// shift, continues no run its receiver may still hold (RFC 3261 §12.2.1.1).
    pub const BROKEN_RULES: &'static [rfc_rules::RuleId] = &[rfc_rules::RuleId::CseqInDialogOrder];
}

/// Where an endpoint's re-attempt stands.
pub(super) enum Stage {
    Owed(Reattempt),
    Planned { re: Reattempt, at: Instant },
    Inviting { re: Reattempt, inv: Box<ClientInvite>, branch: String, deadline: Instant },
    Releasing { branch: String, bye: String, deadline: Instant },
}

/// Close the endpoint's re-attempt.
fn done(st: &mut ActorState<'_>) {
    st.side.reattempt = None;
    st.side.expect.retain(|_, e| !matches!(e, Expect::Reattempt));
    close(st, REATTEMPT);
}

/// When the endpoint next acts on its re-attempt: its send, then the end of
/// the wait for its answer; before the end it waits for (its leg's, or for a
/// late one every leg's), at that end.
pub(super) fn due(st: &mut ActorState<'_>) -> Option<Next> {
    if let Some(Stage::Owed(re)) = st.side.reattempt {
        let end = if re.late { End::Call } else { End::Leg };
        if !ended(st, end) {
            return Some(Next::End(end));
        }
        let at = Instant::now() + re.after;
        st.side.reattempt = Some(Stage::Planned { re, at });
    }
    Some(match st.side.reattempt.as_ref()? {
        Stage::Owed(_) => return None,
        Stage::Planned { at, .. } => Next::At { at: *at, held: *at + ANSWERED_WITHIN },
        Stage::Inviting { deadline, .. } | Stage::Releasing { deadline, .. } => {
            Next::At { at: *deadline, held: *deadline }
        }
    })
}

/// Send the re-attempt once due; fail it once its answer is overdue.
pub(super) async fn fire(st: &mut ActorState<'_>) -> Result<(), StepError> {
    let now = Instant::now();
    match st.side.reattempt.take() {
        Some(Stage::Planned { re, at }) if at <= now => send(st, re).await,
        Some(Stage::Inviting { deadline, .. }) if deadline <= now => {
            Err(StepError::timeout(st.role, Some(ANSWERED_WITHIN), "a final to the re-attempt"))
        }
        Some(Stage::Releasing { deadline, .. }) if deadline <= now => Err(StepError::timeout(
            st.role,
            Some(ANSWERED_WITHIN),
            "the 200 to the re-attempt's BYE",
        )),
        other => {
            st.side.reattempt = other;
            Ok(())
        }
    }
}

/// Re-emit the INVITE the endpoint kept as `re` says; with none kept, the
/// call gave it nothing to re-attempt.
async fn send(st: &mut ActorState<'_>, re: Reattempt) -> Result<(), StepError> {
    let Some(image) = st.agent.kept().invite else {
        unsent(st, REATTEMPT, "re-attempt");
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
    st.side.expect.insert(branch.clone(), Expect::Reattempt);
    let deadline = Instant::now() + ANSWERED_WITHIN;
    st.side.reattempt = Some(Stage::Inviting { re, inv: Box::new(inv), branch, deadline });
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
    match st.side.reattempt.take() {
        Some(Stage::Inviting { re, mut inv, branch: ours, deadline })
            if branch.as_deref() == Some(ours.as_str()) =>
        {
            let status = resp.status();
            if status < 200 {
                inv.absorb_response(resp).await?;
                st.side.reattempt = Some(Stage::Inviting { re, inv, branch: ours, deadline });
                return Ok(true);
            }
            let verdict = judge(st.role, re, status);
            if status >= 300 {
                inv.absorb_response(resp).await?;
                done(st);
            } else {
                release(st, &mut inv, resp, ours).await?;
            }
            verdict.map(|()| true)
        }
        Some(Stage::Releasing { branch: invite, bye, deadline }) => {
            let ours = |b: &str| b == invite || b == bye;
            if !branch.as_deref().is_some_and(ours) {
                st.side.reattempt = Some(Stage::Releasing { branch: invite, bye, deadline });
                return Ok(false);
            }
            let bye_final = resp.cseq().method() == "BYE" && resp.status() >= 200;
            if !bye_final {
                st.side.reattempt = Some(Stage::Releasing { branch: invite, bye, deadline });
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
            done(st);
            Ok(true)
        }
        other => {
            st.side.reattempt = other;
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
    st.side.expect.insert(bye.clone(), Expect::Reattempt);
    let deadline = Instant::now() + ANSWERED_WITHIN;
    st.side.reattempt = Some(Stage::Releasing { branch: invite, bye, deadline });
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
