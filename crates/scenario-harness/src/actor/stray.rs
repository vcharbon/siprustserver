//! The strays an endpoint sends beside its dialog ([`Dialog::try_send_stray`]):
//! one during the call, as a [`GoalStep::Stray`](super::GoalStep::Stray), and
//! one its [`Answers::after_end`](super::answers::Answers) owes once its dialog
//! ended. Each answer to a stray is this module's to judge, never the dialog's
//! fold: the receiver owes the final [`StrayMethod::owed`] names, and any
//! other answer fails the endpoint. Each stray holds the call's settle open
//! until that final arrives; the stray owed after the end holds it from the
//! endpoint's start, so the call never settles before it went.
//!
//! [`Dialog::try_send_stray`]: crate::Dialog::try_send_stray

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::time::Instant;

use sip_message::SipResponse;

use super::ledger::{ObligationKey, ObligationKind};
use super::runner::ActorState;
use super::state::{LegPhase, Observation, ObservedState};
use crate::{StepError, StrayAim, StrayMethod};

/// One stray: what it names and its method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stray {
    pub method: StrayMethod,
    pub aim: StrayAim,
}

impl Stray {
    /// The stray's label in a draw: `<method>@<aim>`.
    pub fn label(self) -> String {
        format!("{}@{}", self.method.as_str(), self.aim.label())
    }
}

/// The stray an endpoint sends `after` its dialog ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LateStray {
    pub stray: Stray,
    pub after: Duration,
}

/// The ordinal of the stray owed after the end: past every goal's.
const LATE_ORDINAL: u32 = u32::MAX;

/// One endpoint's strays: those sent, by top-Via branch, and when the one
/// owed after the end is due.
#[derive(Debug, Default)]
pub(super) struct Strays {
    sent: BTreeMap<String, Sent>,
    late: Option<LateStray>,
    late_due: Option<Instant>,
}

/// A stray sent, its ordinal and the final it drew.
#[derive(Debug)]
struct Sent {
    stray: Stray,
    ordinal: u32,
    answered: Option<u16>,
}

impl Strays {
    /// The strays of an endpoint owing `late` after its end, whose obligation
    /// opens now on `obs` under `role`.
    pub(super) fn new(late: Option<LateStray>, role: &'static str, obs: &ObservedState) -> Self {
        if let Some(late) = late {
            open(obs, role, late.stray, LATE_ORDINAL);
        }
        Self { late, ..Self::default() }
    }
}

/// Open the obligation of `stray` numbered `ordinal`: its final, or for an
/// ACK its sending.
fn open(obs: &ObservedState, role: &'static str, stray: Stray, ordinal: u32) {
    let awaiting = stray.method.owed().map_or("its sending".to_string(), |s| s.to_string());
    obs.record(
        Observation::RequestSent {
            key: ObligationKey::new(role, ObligationKind::Stray, ordinal),
            detail: format!("stray {} awaiting {awaiting}", stray.label()),
        },
        Instant::now(),
    );
}

/// Close the obligation of the stray numbered `ordinal`.
fn close(st: &ActorState<'_>, ordinal: u32) {
    let key = ObligationKey::new(st.role, ObligationKind::Stray, ordinal);
    st.obs.record(Observation::ResponseObserved { key }, Instant::now());
}

/// Send `stray` beside the confirmed dialog, as goal `ordinal`; none sent with
/// no dialog to send it beside. Its obligation closes then, and once an ACK,
/// which nothing answers, went.
async fn send_numbered(
    st: &mut ActorState<'_>,
    stray: Stray,
    ordinal: u32,
) -> Result<(), StepError> {
    let Some(dialog) = st.dialogs.confirmed.as_ref() else {
        close(st, ordinal);
        return Ok(());
    };
    let req = dialog.try_send_stray(stray.method, stray.aim).await?;
    let branch = req.top_via().branch().unwrap_or_default().to_string();
    st.strays.sent.insert(branch, Sent { stray, ordinal, answered: None });
    if stray.method.owed().is_none() {
        close(st, ordinal);
    }
    Ok(())
}

/// Send the in-call `stray`, the goal at the cursor.
pub(super) async fn send(st: &mut ActorState<'_>, stray: Stray) -> Result<(), StepError> {
    let ordinal = u32::try_from(st.goals.position()).unwrap_or(u32::MAX - 1);
    open(&st.obs, st.role, stray, ordinal);
    send_numbered(st, stray, ordinal).await
}

/// How often an endpoint owing a stray after the end looks for that end: an
/// endpoint the call never reached takes nothing that would wake it.
const LATE_LOOK: Duration = Duration::from_secs(1);

/// When the endpoint next acts on the stray owed after the end: its delay
/// past the first look at the ended dialog, or at a call whose every leg
/// ended where this one never opened; at once with no dialog to send it
/// beside; before that end, its next look. `None` once it went.
pub(super) fn late_due(st: &mut ActorState<'_>) -> Option<Instant> {
    let late = st.strays.late?;
    if st.strays.late_due.is_none()
        && st
            .obs
            .with_snapshot(|s| s.leg(st.role).phase() == LegPhase::Terminated || s.all_terminated())
    {
        let after = if st.dialogs.confirmed.is_some() { late.after } else { Duration::ZERO };
        st.strays.late_due = Some(Instant::now() + after);
    }
    Some(st.strays.late_due.unwrap_or_else(|| Instant::now() + LATE_LOOK))
}

/// Send the stray owed after the end once it is due.
pub(super) async fn fire_late(st: &mut ActorState<'_>) -> Result<(), StepError> {
    if st.strays.late_due.is_none_or(|due| Instant::now() < due) {
        return Ok(());
    }
    let Some(late) = st.strays.late.take() else { return Ok(()) };
    st.strays.late_due = None;
    send_numbered(st, late.stray, LATE_ORDINAL).await
}

/// Judge `resp` when it answers one of this endpoint's strays, saying so: the
/// final its receiver owes closes the stray's obligation, its copies change
/// nothing, and any other final, or a response to an ACK, fails.
pub(super) fn answered(st: &mut ActorState<'_>, resp: &SipResponse) -> Result<bool, StepError> {
    let Some(branch) = resp.top_via().branch() else { return Ok(false) };
    let Some(sent) = st.strays.sent.get_mut(branch) else { return Ok(false) };
    let (stray, status) = (sent.stray, resp.status());
    let owed = stray.method.owed();
    if owed.is_some() && status < 200 {
        return Ok(true);
    }
    if owed != Some(status) || sent.answered.is_some_and(|a| a != status) {
        return Err(StepError::WrongStatus {
            who: st.role.to_string(),
            expected: owed.unwrap_or(0),
            got: status,
            reason: format!("stray {}: {}", stray.label(), resp.reason()),
        });
    }
    if sent.answered.replace(status).is_none() {
        let ordinal = sent.ordinal;
        close(st, ordinal);
    }
    Ok(true)
}
