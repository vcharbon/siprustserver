//! The strays an endpoint sends beside its dialog ([`Dialog::try_send_stray`]):
//! one during the call, and one once its dialog ended. The receiver owes the
//! final [`StrayMethod::owed`] names; any other answer fails the endpoint. A
//! stray holds the call's settle open until that final arrives, or for an
//! ACK, which nothing answers, until it went.
//!
//! [`Dialog::try_send_stray`]: crate::Dialog::try_send_stray

use std::time::Duration;

use sip_message::SipResponse;
use tokio::time::Instant;

use super::{close, ended, unsent, End, Expect, Next, LATE_STRAY};
use crate::actor::runner::ActorState;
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

/// The late stray, and when it goes once its dialog ended.
#[derive(Debug)]
pub(super) struct Late {
    late: LateStray,
    at: Option<Instant>,
}

impl Late {
    pub(super) fn new(late: LateStray) -> Self {
        Late { late, at: None }
    }
}

/// What a stray's obligation awaits.
pub(super) fn awaiting(stray: Stray) -> String {
    let awaiting = stray.method.owed().map_or("its sending".to_string(), |s| s.to_string());
    format!("stray {} awaiting {awaiting}", stray.label())
}

/// Send `stray` beside the confirmed dialog under obligation `ordinal`; with
/// no dialog to send it beside, it is unsent.
pub(super) async fn send(
    st: &mut ActorState<'_>,
    stray: Stray,
    ordinal: u32,
) -> Result<(), StepError> {
    let Some(dialog) = st.dialogs.confirmed.as_ref() else {
        unsent(st, ordinal, &format!("stray {}", stray.label()));
        return Ok(());
    };
    let req = dialog.try_send_stray(stray.method, stray.aim).await?;
    let branch = req.top_via().branch().unwrap_or_default().to_string();
    st.side.expect.insert(branch, Expect::Stray { stray, ordinal, answered: None });
    if stray.method.owed().is_none() {
        close(st, ordinal);
    }
    Ok(())
}

/// When the late stray goes: `after` past the end of the endpoint's leg, or
/// of a call whose every leg ended where this one never opened, and at that
/// end with no dialog to send it beside; before that end, at the end.
pub(super) fn late_due(st: &mut ActorState<'_>) -> Option<Next> {
    let at = st.side.late_stray.as_ref()?.at;
    let at = match at {
        Some(at) => at,
        None if ended(st, End::Leg) => {
            let dialog = st.dialogs.confirmed.is_some();
            let late = st.side.late_stray.as_mut()?;
            let after = if dialog { late.late.after } else { Duration::ZERO };
            *late.at.insert(Instant::now() + after)
        }
        None => return Some(Next::End(End::Leg)),
    };
    Some(Next::At { at, held: at })
}

/// Send the late stray once it is due.
pub(super) async fn fire_late(st: &mut ActorState<'_>) -> Result<(), StepError> {
    let due = st.side.late_stray.as_ref().and_then(|l| l.at).is_some_and(|at| at <= Instant::now());
    let Some(late) = st.side.late_stray.take_if(|_| due) else { return Ok(()) };
    send(st, late.late.stray, LATE_STRAY).await
}

/// Judge `resp`, an answer to the stray sent under `branch`: the final its
/// receiver owes closes the stray's obligation, its copies change nothing,
/// and any other final, or a response to an ACK, fails.
pub(super) fn answered(
    st: &mut ActorState<'_>,
    branch: &str,
    resp: &SipResponse,
) -> Result<(), StepError> {
    let Some(Expect::Stray { stray, ordinal, answered }) = st.side.expect.get_mut(branch) else {
        return Ok(());
    };
    let (stray, ordinal, status) = (*stray, *ordinal, resp.status());
    let owed = stray.method.owed();
    if owed.is_some() && status < 200 {
        return Ok(());
    }
    if owed != Some(status) || answered.is_some_and(|a| a != status) {
        return Err(StepError::WrongStatus {
            who: st.role.to_string(),
            expected: owed.unwrap_or(0),
            got: status,
            reason: format!("stray {}: {}", stray.label(), resp.reason()),
        });
    }
    if answered.replace(status).is_none() {
        close(st, ordinal);
    }
    Ok(())
}
