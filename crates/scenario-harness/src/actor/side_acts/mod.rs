//! What an endpoint sends beside its call's own exchanges, each a deviation
//! its spec declares ([`SideActs`]) or a goal step names: a stray during the
//! call ([`super::GoalStep::Stray`]) or once its dialog ended, a probe
//! ([`super::probe_mark`]), a late copy of one of its messages, an INVITE
//! re-attempted after its call, and a callee's answer to the new call such a
//! re-attempt opens.
//!
//! One engine runs them all. One scheduler: each act states when it next
//! acts, at an instant or at the end it waits for, which the observed
//! state's tick wakes. One expectations table: what an answer to each request
//! sent beside the call is held to, by top-Via branch; a stray's and the
//! re-attempt's answers are taken here, a probe's judged once its dialog
//! closed the request's obligation. One obligation kind, [`ObligationKind::SideAct`], holds the call's
//! settle open until each act is done; the new call keeps its own,
//! [`ObligationKind::NewCall`]. One dwell, [`Dwell::SideAct`], moves the
//! settle's start past the last act. An act the call gave nothing to send
//! is counted here once and noted on the call (`unsent: …`).

mod late_copy;
pub(super) mod new_call;
mod reattempt;
mod stray;

use std::collections::BTreeMap;
use std::time::Duration;

use sip_message::{SipRequest, SipResponse};
use tokio::time::Instant;

pub use late_copy::{LateCopy, Side};
pub use reattempt::{CseqShift, NewCall, NewCallAnswer, Reattempt};
pub use stray::{LateStray, Stray};

use super::ledger::{ObligationKey, ObligationKind};
use super::pacing::Dwell;
use super::runner::ActorState;
use super::state::{LegPhase, Observation, ObservedState, StateInner};
use crate::{Agent, StepError};

/// The side acts one endpoint declares; none by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SideActs {
    /// A stray sent once the endpoint's dialog ended ([`LateStray`]).
    pub after_end: Option<LateStray>,
    /// One of the endpoint's messages sent again off its peer's transaction
    /// hold ([`LateCopy`]).
    pub late_copy: Option<LateCopy>,
    /// The caller's INVITE sent again once its call ended ([`Reattempt`]).
    pub reattempt: Option<Reattempt>,
    /// How a callee answers the new call a re-attempt may open ([`NewCall`]).
    pub new_call: Option<NewCall>,
}

impl SideActs {
    /// Whether the endpoint sends anything once its call ended.
    pub fn after_the_call(&self) -> bool {
        self.after_end.is_some() || self.late_copy.is_some()
    }
}

/// The obligation ordinals of the acts owed after the call, past every
/// in-call stray's goal position.
const LATE_STRAY: u32 = u32::MAX;
const LATE_COPY: u32 = u32::MAX - 1;
const REATTEMPT: u32 = u32::MAX - 2;

/// What an answer to a request sent beside the call is held to.
#[derive(Debug)]
enum Expect {
    /// A stray, by its obligation ordinal, and the final it drew: taken here.
    Stray { stray: Stray, ordinal: u32, answered: Option<u16> },
    /// A probe, by its mark: its final judged once its dialog took it.
    Probe(String),
    /// The re-attempt's INVITE or its BYE: taken here.
    Reattempt,
}

/// One endpoint's side acts as they stand.
#[derive(Default)]
pub(super) struct Acts {
    expect: BTreeMap<String, Expect>,
    late_stray: Option<stray::Late>,
    copy: Option<late_copy::Stage>,
    reattempt: Option<reattempt::Stage>,
    new_call: new_call::NewCalls,
}

impl Acts {
    /// The acts `spec` declares for `agent` under `role`: each act owed after
    /// the call opens its obligation now on `obs`, and the agent keeps from
    /// now on what a late copy or a re-attempt repeats.
    pub(super) fn new(
        spec: SideActs,
        role: &'static str,
        obs: &ObservedState,
        agent: &Agent,
    ) -> Self {
        let mut acts = Acts { new_call: new_call::NewCalls::new(spec.new_call), ..Acts::default() };
        if let Some(late) = spec.after_end {
            open(obs, role, LATE_STRAY, stray::awaiting(late.stray));
            acts.late_stray = Some(stray::Late::new(late));
        }
        if spec.late_copy.is_some() || spec.reattempt.is_some() {
            agent.keep_for_copy();
        }
        if let Some(copy) = spec.late_copy {
            open(
                obs,
                role,
                LATE_COPY,
                format!("late copy {} awaiting its judgement", copy.label()),
            );
            acts.copy = Some(late_copy::Stage::Owed(copy));
        }
        if let Some(re) = spec.reattempt {
            open(obs, role, REATTEMPT, "re-attempt awaiting its end".to_string());
            acts.reattempt = Some(reattempt::Stage::Owed(re));
        }
        acts
    }
}

/// The key of the side act numbered `ordinal`.
fn key(role: &'static str, ordinal: u32) -> ObligationKey {
    ObligationKey::new(role, ObligationKind::SideAct, ordinal)
}

/// Open the side act numbered `ordinal`, awaiting `detail`.
fn open(obs: &ObservedState, role: &'static str, ordinal: u32, detail: String) {
    obs.record(Observation::RequestSent { key: key(role, ordinal), detail }, Instant::now());
}

/// Close the side act numbered `ordinal`.
fn close(st: &ActorState<'_>, ordinal: u32) {
    st.obs.record(Observation::ResponseObserved { key: key(st.role, ordinal) }, Instant::now());
}

/// Close the side act numbered `ordinal`, `what`, which the call gave
/// nothing to send: counted on the call's notes.
fn unsent(st: &ActorState<'_>, ordinal: u32, what: &str) {
    close(st, ordinal);
    st.ctx.note(format!("{UNSENT}{} {what}", st.role));
}

/// The prefix of the call note naming an act drawn and never sent.
pub const UNSENT: &str = "unsent: ";

/// Note each in-call stray the endpoint's goals passed over unfired.
pub(super) fn note_passed_strays(st: &mut ActorState<'_>) {
    for stray in st.goals.take_unsent() {
        st.ctx.note(format!("{UNSENT}{} stray {}", st.role, stray.label()));
    }
}

/// The end an act owed after the call waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// The endpoint's leg ended, or the whole call where it never opened.
    Leg,
    /// Every leg of the call ended.
    Call,
}

impl End {
    fn reached(self, s: &StateInner, role: &'static str) -> bool {
        match self {
            End::Leg => s.leg(role).phase() == LegPhase::Terminated || s.all_terminated(),
            End::Call => s.all_terminated(),
        }
    }
}

/// Whether the call reached `end` for this endpoint.
fn ended(st: &ActorState<'_>, end: End) -> bool {
    st.obs.with_snapshot(|s| end.reached(s, st.role))
}

/// When one act next acts.
pub(super) enum Next {
    /// At `at`; the call's settle waits past `held`.
    At { at: Instant, held: Instant },
    /// Once the call reaches this end, which it has not yet.
    End(End),
}

/// When the endpoint next acts on its side acts: at an instant, at an end
/// the observed state's tick announces, or both. `None` with nothing owed.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Wake {
    at: Option<Instant>,
    end: Option<End>,
}

/// The endpoint's next wake, each act planned once the end it waits for is
/// reached; the settle waits past the last act ([`Dwell::SideAct`]).
pub(super) fn due(st: &mut ActorState<'_>) -> Option<Wake> {
    let nexts = [stray::late_due(st), late_copy::due(st), reattempt::due(st)];
    let mut wake = Wake::default();
    let mut held: Option<Instant> = None;
    for next in nexts.into_iter().flatten() {
        match next {
            Next::At { at, held: h } => {
                wake.at = Some(wake.at.map_or(at, |w| w.min(at)));
                held = Some(held.map_or(h, |x| x.max(h)));
            }
            Next::End(end) => {
                wake.end = Some(if wake.end == Some(End::Leg) { End::Leg } else { end });
            }
        }
    }
    if let Some(held) = held {
        st.obs.pacing.dwell_until(st.role, Dwell::SideAct, held);
    }
    (wake.at.is_some() || wake.end.is_some()).then_some(wake)
}

/// How far an end-wait looks: past any call; the settle bounds the call.
const FAR: Duration = Duration::from_secs(3600);

/// Wait for `wake`: its instant, or the tick that shows its end reached.
pub(super) async fn wait(obs: &ObservedState, role: &'static str, wake: Wake) {
    let end = async {
        match wake.end {
            Some(end) => {
                let far = Instant::now() + FAR;
                let _ = super::await_pred(obs, role, move |s| end.reached(s, role), far).await;
            }
            None => std::future::pending().await,
        }
    };
    let time = async {
        match wake.at {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = end => {}
        () = time => {}
    }
}

/// Act on whatever is due.
pub(super) async fn fire(st: &mut ActorState<'_>) -> Result<(), StepError> {
    stray::fire_late(st).await?;
    late_copy::fire(st).await?;
    reattempt::fire(st).await
}

/// Drop the acts `st` still owes and forget the probes it sent: its call
/// leaves its scenario. A re-attempt whose INVITE is out runs to its end.
pub(super) fn abandon(st: &mut ActorState<'_>) {
    st.side.expect.retain(|_, e| !matches!(e, Expect::Probe(_)));
    if st.side.late_stray.take().is_some() {
        close(st, LATE_STRAY);
    }
    if st.side.copy.take().is_some() {
        close(st, LATE_COPY);
    }
    if matches!(
        st.side.reattempt,
        Some(reattempt::Stage::Owed(_) | reattempt::Stage::Planned { .. })
    ) {
        st.side.reattempt = None;
        close(st, REATTEMPT);
    }
}

/// Send the in-call `stray`, the goal at the cursor.
pub(super) async fn send_stray(st: &mut ActorState<'_>, stray: Stray) -> Result<(), StepError> {
    let ordinal = u32::try_from(st.goals.position()).unwrap_or(REATTEMPT - 1).min(REATTEMPT - 1);
    open(&st.obs, st.role, ordinal, stray::awaiting(stray));
    stray::send(st, stray, ordinal).await
}

impl Acts {
    /// Note `req`, just sent, when it is a probe.
    pub(super) fn probe_sent(&mut self, req: &SipRequest) {
        let (Some(mark), Some(branch)) =
            (super::probe::mark_of_request(req), req.top_via().branch())
        else {
            return;
        };
        self.expect.insert(branch.to_string(), Expect::Probe(mark));
    }

    /// Judge `resp` when it is the final of a probe sent under `branch`: the
    /// probe is answered, passing or failing; None when it is no probe's
    /// final.
    fn probe_final(
        &mut self,
        role: &'static str,
        branch: &str,
        resp: &SipResponse,
    ) -> Option<Result<(), StepError>> {
        if resp.status() < 200 || !matches!(self.expect.get(branch), Some(Expect::Probe(_))) {
            return None;
        }
        let Some(Expect::Probe(mark)) = self.expect.remove(branch) else { return None };
        Some(super::probe::judge(role, &mark, resp))
    }

    /// Fail when a probe this endpoint sent awaits its final as it hangs up.
    pub(super) fn no_probe_unanswered(&self, role: &'static str) -> Result<(), StepError> {
        let open = self.expect.values().find_map(|e| match e {
            Expect::Probe(mark) => Some(mark),
            _ => None,
        });
        match open {
            None => Ok(()),
            Some(mark) => Err(StepError::UnexpectedKind {
                who: role.to_string(),
                detail: format!("probe {mark} unanswered as its sender hung up"),
            }),
        }
    }
}

/// Judge `resp` when it answers a request sent beside the call, saying
/// whether it is taken here: a stray's and the re-attempt's are; a probe's
/// goes on to its dialog ([`probe_answered`]).
pub(super) async fn answered(
    st: &mut ActorState<'_>,
    resp: &SipResponse,
) -> Result<bool, StepError> {
    let Some(branch) = resp.top_via().branch().map(str::to_string) else { return Ok(false) };
    match st.side.expect.get(&branch) {
        None | Some(Expect::Probe(_)) => Ok(false),
        Some(Expect::Stray { .. }) => stray::answered(st, &branch, resp).map(|()| true),
        Some(Expect::Reattempt) => reattempt::answered(st, resp).await,
    }
}

/// Judge `resp` when it is the final of a probe, once its dialog closed the
/// request's obligation.
pub(super) fn probe_answered(st: &mut ActorState<'_>, resp: &SipResponse) -> Result<(), StepError> {
    let Some(branch) = resp.top_via().branch() else { return Ok(()) };
    st.side.probe_final(st.role, branch, resp).unwrap_or(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::Acts;
    use crate::actor::probe::tests::{answer, options};

    /// A probe whose final has not arrived fails its sender's hang-up; its
    /// final clears it.
    #[test]
    fn a_probe_unanswered_at_the_hang_up_fails() {
        let mut acts = Acts::default();
        acts.probe_sent(&options("alice-1"));
        assert!(acts.no_probe_unanswered("alice").is_err());
        let branch = options("alice-1").top_via().branch().unwrap_or_default().to_string();
        assert!(acts.probe_final("alice", &branch, &answer(200, Some("alice-1"))).is_some());
        assert!(acts.no_probe_unanswered("alice").is_ok());
    }
}
