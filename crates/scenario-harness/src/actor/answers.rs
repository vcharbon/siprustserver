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

/// How an endpoint answers an in-dialog `OPTIONS` (RFC 3261 §11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptionsReply {
    /// `200 OK`.
    #[default]
    Ok,
    /// This final of 300 or more: a refusal (`403`, `405`, `501`) or one that
    /// ends the dialog (`404`, `481`, RFC 5057 §5.1).
    Refused(u16),
    /// Taken and never answered: the asker's Timer F ends it.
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
/// request of `prack` or `notify` is answered (a PRACK's `200` after the hold
/// its provisional asked for), or under [`Reply::Never`] taken and never
/// answered: the asker's Timer F ends that transaction alone (RFC 3261
/// §17.1.2.2); an unanswered NOTIFY ends only its subscription (RFC 6665
/// §4.1.2.2). An `OPTIONS` draws `options` ([`OptionsReply`]); the teardown
/// of a dialog whose OPTIONS went unanswered or drew a dialog-ending final is
/// the asker's (§12.2.1.2). A caller sends the PRACK of each reliable
/// provisional it takes under `own_prack`: held for a time, or under
/// [`Hold::UntilFinal`] withheld until the INVITE's final, which the
/// answerer's give-up at 64·T1 with a 5xx brings (RFC 3262 §3). A CANCEL
/// of its pending INVITE draws, under `ring_on_cancel`, that unreliable
/// bodyless provisional on the INVITE between the CANCEL's `200` and the
/// INVITE's `487`: the ringing of a callee whose provisional crossed the
/// CANCEL (RFC 3261 §9.2); never on an INVITE requiring `100rel`. Under
/// `answer_on_cancel` that CANCEL draws the callee's 2xx to the INVITE in place
/// of the `487`: an answer that crossed the CANCEL, which has no effect then
/// (§9.2); a reliable provisional still unacknowledged keeps the `487` (RFC
/// 3262 §3). Under `refusals`, a refusing [`Answer`] refuses that many renegotiations of the
/// dialog, then answers the next ones with its 2xx: a glare its peer settles
/// by retrying (RFC 3261 §14.1); `None` refuses every one. Under
/// `early_offer_eager`, a caller's early UPDATE may carry an offer as soon as
/// RFC 3311 §5.1 allows, not once her PRACK drew its 2xx: on the reliable
/// provisional that answered her INVITE's offer, or once her PRACK answering
/// that provisional's offer left. Under `info`, every INFO taken is refused
/// with that final. A BYE ending the dialog draws its `200` after `bye_hold`:
/// past T1 its sender re-sends it on the same transaction (§17.1.2.2), and
/// owes no second BYE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Answers {
    pub reinvite: Answer,
    pub update: Answer,
    pub prack: Reply,
    pub notify: Reply,
    pub options: OptionsReply,
    pub own_prack: Hold,
    pub ring_on_cancel: Option<u16>,
    pub answer_on_cancel: bool,
    pub refusals: Option<u32>,
    pub early_offer_eager: bool,
    pub info: Option<u16>,
    pub bye_hold: Duration,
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
    /// The renegotiations refused so far as an [`Answer`] states; a `500`
    /// to one arriving while another is held is not among them.
    pub(super) refused: u32,
    pub(super) pracks: Vec<super::held_pracks::HeldPrack>,
    /// The PRACKs and NOTIFYs taken and never answered, kept so their
    /// retransmissions meet their own transaction.
    pub(super) unanswered: Vec<ServerTxn>,
    /// The BYEs whose `200` is held, each with its instant.
    byes: Vec<HeldBye>,
}

/// A BYE whose `200` is held.
struct HeldBye {
    at: Instant,
    key: ObligationKey,
    uas: Box<ServerTxn>,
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

/// The [`Answer`] this endpoint gives a confirmed dialog's `method`: past
/// its [`Answers::refusals`], a refusing one answers with its 2xx.
pub(super) fn answer_for(st: &ActorState<'_>, method: &str) -> Answer {
    let answer = match method {
        "INVITE" => st.holds.answers.reinvite,
        "UPDATE" => st.holds.answers.update,
        _ => Answer::default(),
    };
    let spent = st.holds.answers.refusals.is_some_and(|n| st.holds.refused >= n);
    if answer.refuse.is_some() && spent {
        return Answer { refuse: None, ..answer };
    }
    answer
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

/// Send the refusal an [`Answer`] states for `uas`, counted against
/// [`Answers::refusals`].
pub(super) async fn refuse_as_answered(
    st: &mut ActorState<'_>,
    uas: ServerTxn,
    status: u16,
) -> Result<(), StepError> {
    st.holds.refused += 1;
    refuse(st, uas, status).await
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

/// Answer the BYE `uas` `200`, at once or after [`Answers::bye_hold`]; the
/// obligation keeps the call open until a held one is sent.
pub(super) async fn answer_bye(
    st: &mut ActorState<'_>,
    mut uas: ServerTxn,
) -> Result<(), StepError> {
    let hold = st.holds.answers.bye_hold;
    if hold.is_zero() {
        return uas.respond(200, "OK").try_send().await.map(drop);
    }
    let now = Instant::now();
    st.holds.opened += 1;
    let key = ObligationKey::new(st.role, ObligationKind::HeldAnswer, st.holds.opened);
    let detail = "BYE final held".to_string();
    st.obs.record(Observation::RequestSent { key, detail }, now);
    st.holds.byes.push(HeldBye { at: now + hold, key, uas: Box::new(uas) });
    Ok(())
}

/// When the earliest held final is due.
pub(super) fn due(st: &ActorState<'_>) -> Option<Instant> {
    let byes = st.holds.byes.iter().map(|h| h.at);
    st.holds.answered.iter().map(|h| h.at).chain(byes).min()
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
            Some(status) => refuse_as_answered(st, *held.uas, status).await?,
            None => super::react::answer_reoffer(st, *held.uas).await?,
        }
    }
    fire_byes(st, until).await
}

/// Send the `200` of every held BYE due by `until`.
async fn fire_byes(st: &mut ActorState<'_>, until: Option<Instant>) -> Result<(), StepError> {
    let (due, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut st.holds.byes)
        .into_iter()
        .partition(|h| until.is_none_or(|t| h.at <= t));
    st.holds.byes = kept;
    for mut held in due {
        held.uas.respond(200, "OK").try_send().await?;
        st.obs.record(Observation::ResponseObserved { key: held.key }, Instant::now());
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
