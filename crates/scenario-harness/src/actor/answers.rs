//! How an endpoint answers the renegotiations it takes on a confirmed dialog
//! (a re-INVITE, RFC 3261 §14.2; an UPDATE, RFC 3311 §5.2): at once with its
//! description, after a hold, or refused with a final the RFCs allow there.
//!
//! A held answer keeps its server transaction open, well inside the peer's
//! Timer B or F (64·T1): the peer re-sends an UPDATE meanwhile, and a re-INVITE
//! stays in progress, so neither side starts another on the dialog (§14.1). A
//! BYE taken while an answer is held draws `487` to the held request
//! (§15.1.2), and the endpoint's own BYE sends what it holds before it leaves.

use std::time::Duration;

use tokio::time::Instant;

use super::ledger::{ObligationKey, ObligationKind};
use super::runner::ActorState;
use super::state::Observation;
use crate::{ServerTxn, StepError};

/// What the endpoint does with one kind of renegotiation it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Answer {
    /// How long the final waits after the request arrives.
    pub hold: Duration,
    /// The final: `None` the endpoint's 2xx with its description, else this
    /// non-2xx status (`488`, `500` with `Retry-After`, `491`, …).
    pub refuse: Option<u16>,
}

impl Answer {
    /// The default: a 2xx at once.
    pub fn is_default(&self) -> bool {
        self.hold.is_zero() && self.refuse.is_none()
    }
}

/// Whether an endpoint answers a request it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Reply {
    /// Answered as the endpoint answers it.
    #[default]
    Answered,
    /// Taken and never answered: the asker's transaction times out alone.
    Never,
}

/// How long a caller holds back the PRACK it owes a reliable provisional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Hold {
    /// Sent at once.
    #[default]
    Now,
    /// Sent this long after it is owed.
    For(Duration),
    /// Sent when the INVITE it rides takes its final, the far end's give-up
    /// at 64·T1 among them.
    UntilFinal,
}

impl Hold {
    /// [`Hold::For`] `after`, [`Hold::Now`] when `after` is zero.
    pub fn after(after: Duration) -> Self {
        if after.is_zero() {
            Hold::Now
        } else {
            Hold::For(after)
        }
    }

    /// How long the PRACK waits by time: none for [`Hold::UntilFinal`], which
    /// no time sends.
    pub fn delay(self) -> Option<Duration> {
        match self {
            Hold::Now => Some(Duration::ZERO),
            Hold::For(after) => Some(after),
            Hold::UntilFinal => None,
        }
    }
}

/// How the endpoint answers each request method it takes on a dialog, and
/// how long it holds the PRACKs it sends.
///
/// `reinvite` and `update` serve every renegotiation of their method. A
/// request of `prack`, `notify` or `options` is answered (a PRACK's `200`
/// after the hold its provisional asked for), or under [`Reply::Never`] taken
/// and never answered: the asker's Timer F ends that transaction alone (RFC
/// 3261 §17.1.2.2); an unanswered NOTIFY ends only its subscription (RFC 6665
/// §4.1.2.2), and the teardown of a dialog whose OPTIONS went unanswered is
/// the asker's (§12.2.1.2). A caller sends the PRACK of each reliable
/// provisional it takes under `own_prack`: held for a time, or under
/// [`Hold::UntilFinal`] withheld until the INVITE's final, which the
/// answerer's give-up at 64·T1 with a 5xx brings (RFC 3262 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Answers {
    pub reinvite: Answer,
    pub update: Answer,
    pub prack: Reply,
    pub notify: Reply,
    pub options: Reply,
    pub own_prack: Hold,
}

impl Answers {
    /// Whether the endpoint withholds its PRACK until the INVITE's final.
    pub fn withholds_prack(&self) -> bool {
        self.own_prack == Hold::UntilFinal
    }
}

/// What an endpoint holds back or refuses: how it answers renegotiations, the
/// finals and PRACKs it holds, and how many finals it ever held.
#[derive(Default)]
pub(super) struct Holds {
    pub(super) answers: Answers,
    pub(super) answered: Vec<Held>,
    pub(super) opened: u32,
    pub(super) pracks: Vec<super::held_pracks::HeldPrack>,
    /// The PRACKs and NOTIFYs taken and never answered, kept so their
    /// retransmissions meet their own transaction.
    pub(super) unanswered: Vec<ServerTxn>,
}

impl Holds {
    pub(super) fn new(answers: Answers) -> Self {
        Self { answers, ..Self::default() }
    }
}

/// A renegotiation whose final is held.
pub(super) struct Held {
    pub(super) at: Instant,
    pub(super) key: ObligationKey,
    pub(super) uas: Box<ServerTxn>,
    pub(super) answer: Answer,
}

/// The [`Answer`] this endpoint gives a confirmed dialog's `method`.
pub(super) fn answer_for(st: &ActorState<'_>, method: &str) -> Answer {
    match method {
        "INVITE" => st.holds.answers.reinvite,
        "UPDATE" => st.holds.answers.update,
        _ => Answer::default(),
    }
}

/// Hold `uas`'s final for `answer.hold`, a re-INVITE's after its 100 Trying
/// (RFC 3261 §17.2.1); the obligation keeps the call open until it is sent.
pub(super) async fn hold(
    st: &mut ActorState<'_>,
    mut uas: ServerTxn,
    answer: Answer,
) -> Result<(), StepError> {
    if uas.request().method().as_str() == "INVITE" {
        uas.respond(100, "Trying").try_send().await?;
    }
    let now = Instant::now();
    st.holds.opened += 1;
    let key = ObligationKey::new(st.role, ObligationKind::HeldAnswer, st.holds.opened);
    let detail = format!("{} final held", uas.request().method().as_str());
    st.obs.record(Observation::RequestSent { key, detail }, now);
    st.holds.answered.push(Held { at: now + answer.hold, key, uas: Box::new(uas), answer });
    Ok(())
}

/// Send a refusal of `uas`: a re-INVITE's then awaits its hop-ACK.
pub(super) async fn refuse(
    st: &mut ActorState<'_>,
    mut uas: ServerTxn,
    status: u16,
) -> Result<(), StepError> {
    let retry_after = matches!(status, 500 | 503).then_some(1);
    super::refusal::refusal(&mut uas, status, &[], retry_after).try_send().await?;
    if uas.request().method().as_str() == "INVITE" {
        super::answer::arm_reject_final(st, &uas, status);
    }
    Ok(())
}

/// When the earliest held final is due.
pub(super) fn due(st: &ActorState<'_>) -> Option<Instant> {
    st.holds.answered.iter().map(|h| h.at).min()
}

/// Send every held final due by `until` (`None`: every one): its refusal, or
/// the answer the endpoint gives at once.
pub(super) async fn fire(st: &mut ActorState<'_>, until: Option<Instant>) -> Result<(), StepError> {
    let (due, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut st.holds.answered)
        .into_iter()
        .partition(|h| until.is_none_or(|t| h.at <= t));
    st.holds.answered = kept;
    for held in due {
        st.obs.record(Observation::ResponseObserved { key: held.key }, Instant::now());
        match held.answer.refuse {
            Some(status) => refuse(st, *held.uas, status).await?,
            None => super::react::answer_reoffer(st, *held.uas).await?,
        }
    }
    Ok(())
}

/// Whether this endpoint may start a renegotiation of its own: none of the
/// peer's is in progress, held, or answered with its ACK still owed (RFC 3261
/// §14.1).
pub(super) fn may_renegotiate(st: &ActorState<'_>) -> bool {
    st.holds.answered.is_empty() && !st.rounds.answered_open()
}

/// A BYE ended the dialog: every held request draws `487` (RFC 3261 §15.1.2).
pub(super) async fn terminate(st: &mut ActorState<'_>) -> Result<(), StepError> {
    for held in std::mem::take(&mut st.holds.answered) {
        st.obs.record(Observation::ResponseObserved { key: held.key }, Instant::now());
        let mut uas = *held.uas;
        super::refusal::refusal(&mut uas, 487, &[], None).try_send().await?;
        if uas.request().method().as_str() == "INVITE" {
            super::answer::arm_reject_final(st, &uas, 487);
        }
    }
    Ok(())
}
