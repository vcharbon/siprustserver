//! The media relay a host may give the worker ([`AnchorPort`]): a call routed
//! while one is given holds a relay session from its initial consult to its
//! end, and its descriptions name the relay's addresses (`b2bua_core::anchor`).
//! The session is named from the call ([`session_name`]) and owed from its
//! creation write, so any node holding the record releases it, by name, with
//! or without the grant. A worker given none allocates nothing, awaits
//! nothing more and sends no command: its calls carry no anchor.

use std::net::SocketAddr;

use async_trait::async_trait;
use b2bua_core::anchor::{disown_session, grant_session, owe_session};
use call::{Call, TerminationCause};
use sip_message::SipRequest;

use crate::config::B2buaConfig;
use crate::effects::{FireAndForgetEffect, HandlerResult};
use crate::initial_invite::Initial;
use crate::obligations::ObligationSet;
use crate::repl::Readiness;
use crate::router::RouterCtx;
use crate::setup_budget::SetupBudget;

pub use b2bua_core::anchor::{
    anchor_of, carry_anchor, session_name, session_owed, AnchorCommand, AnchorObligation,
    AnchorSide, AnchorSideId, CallAnchor, HeldOffer, PartyAddress, ANCHOR_EXT,
};

/// What the relay granted a session: where it receives each side's party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorGrant {
    /// Where the relay receives the caller.
    pub caller: SocketAddr,
    /// Where the relay receives every party the call dials.
    pub callee: SocketAddr,
}

/// The relay granted no session; the text says why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("media relay refused: {0}")]
pub struct AnchorRefused(pub String);

/// The reason phrase of the 503 a call the relay granted no session gets.
pub const NO_ANCHOR_REASON: &str = "Service Unavailable - no media relay session";

/// A media relay as the worker drives it. A session is known by its name
/// alone: an allocation repeated under one name answers the grant it gave,
/// and a command naming it is taken from any port on the same relay pair,
/// whichever port allocated it.
#[async_trait]
pub trait AnchorPort: Send + Sync {
    /// The name of the relay pair this port drives: the anchor slot of every
    /// call it holds a session for names it, from the call's creation write.
    fn pair(&self) -> &str;

    /// The session `session` of two sides, allocated if the relay holds none
    /// of that name.
    async fn allocate(&self, session: &str) -> Result<AnchorGrant, AnchorRefused>;

    /// Hand `command` over, after the commands handed before it; never waits
    /// for the relay.
    fn command(&self, command: AnchorCommand);
}

/// The media relay an initial consult allocates on.
#[derive(Clone, Copy)]
pub struct Anchoring<'a> {
    port: &'a dyn AnchorPort,
    /// The worker's readiness: a worker whose endpoint left the slice is no
    /// longer in charge of the calls it consults.
    readiness: &'a Readiness,
    /// The consult runs in the turn the call is born in: no consult asked
    /// the relay for its session before.
    birth: bool,
}

impl<'a> Anchoring<'a> {
    /// The relay `ctx`'s worker was given, for the consult of the turn a
    /// call is born in; `None` where it was given none.
    pub(crate) fn at_birth(ctx: &'a RouterCtx) -> Option<Self> {
        Self::of(ctx, true)
    }

    /// The relay `ctx`'s worker was given, for the consult of a call an
    /// earlier owner's consult may have allocated for; `None` where it was
    /// given none.
    pub(crate) fn resumed(ctx: &'a RouterCtx) -> Option<Self> {
        Self::of(ctx, false)
    }

    /// The relay `ctx`'s worker was given, for a consult in the call's birth
    /// turn when `birth`.
    fn of(ctx: &'a RouterCtx, birth: bool) -> Option<Self> {
        let readiness = &ctx.readiness;
        ctx.anchor.as_deref().map(|port| Self { port, readiness, birth })
    }

    /// `call`, routed, holding its session, allocated within `budget`. The
    /// call owes the session's release whatever the relay answers.
    pub(crate) async fn allocate(
        self,
        call: &mut Call,
        budget: SetupBudget,
    ) -> Result<(), AnchorRefused> {
        let pair = self.port.pair();
        owe_session(call, pair);
        let grant = budget
            .bound(self.port.allocate(session_name(call)))
            .await
            .unwrap_or_else(|| Err(AnchorRefused("the setup budget ran out".to_string())))?;
        grant_session(call, pair, &CallAnchor::granted(grant.caller, grant.callee));
        Ok(())
    }
}

/// `treated`, the treatment of the call whose caller's INVITE is
/// `a_invite`, once `anchor`, the relay the worker was given, granted a
/// routed call its session within `budget`, so the INVITE the route dials
/// names the relay. A route the relay grants no session is refused
/// ([`refused`]), its session still owed. A worker whose endpoint left the
/// slice asks the relay nothing: the route stands unanchored, and the
/// consult's turn refuses it ([`leave_to_the_new_owner`]). A final the
/// call's birth turn treats it with owes no session; a final of a later
/// consult still owes the one an earlier consult may have allocated. Any
/// treatment of a worker given no relay stands as it is.
pub(crate) async fn allocated(
    anchor: Option<Anchoring<'_>>,
    treated: Initial,
    a_invite: &SipRequest,
    config: &B2buaConfig,
    now_ms: i64,
    budget: SetupBudget,
) -> Initial {
    match (anchor, treated) {
        (Some(anchoring), routed @ Initial::Route { .. })
            if anchoring.readiness.left_the_slice() =>
        {
            routed
        }
        (Some(anchoring), Initial::Route { mut call, route }) => {
            match anchoring.allocate(&mut call, budget).await {
                Ok(()) => Initial::Route { call, route },
                Err(_) => Initial::Final(Box::new(refused(*call, a_invite, config, now_ms))),
            }
        }
        (Some(anchoring), Initial::Final(mut result)) if anchoring.birth => {
            disown_session(&mut result.call);
            Initial::Final(result)
        }
        (_, treated) => treated,
    }
}

/// `call`, about to be created by the turn its caller's INVITE is
/// consulted in, owing the release of a session on the relay `ctx`'s worker
/// was given; a worker given none leaves it as it is.
pub(crate) fn owe_from_birth(ctx: &RouterCtx, call: &mut Call) {
    if let Some(port) = &ctx.anchor {
        owe_session(call, port.pair());
    }
}

/// `call`, refused by a worker whose endpoint left the slice, owing no relay
/// session here: the call is its backups' (ADR-0047), and the one in charge
/// of it releases the session. A session this worker allocated before it
/// left is that owner's to release, or the relay's reconciliation's where no
/// node holds the call. A call owing none is left as it is.
pub(crate) fn leave_to_the_new_owner(call: &mut Call) {
    if session_owed(call) {
        disown_session(call);
    }
}

/// Release, with no turn, the session `call`'s record owes, on the relay
/// `ctx`'s worker was given: the release of an ended body met here, behind
/// the gates its limiter key's release passed. A record owing none, or a
/// worker given no relay, sends nothing.
pub(crate) fn release_owed(ctx: &RouterCtx, call: &Call) {
    let Some(port) = &ctx.anchor else { return };
    if session_owed(call) {
        port.command(AnchorCommand::Release { session: session_name(call).to_string() });
    }
}

/// The session releases among `effects`, a deferred end's: what leaves with
/// its wire when its primary is read dead, as its limiter keys do.
pub(crate) fn releases_in(effects: Vec<FireAndForgetEffect>) -> Vec<FireAndForgetEffect> {
    effects
        .into_iter()
        .filter(|e| matches!(e, FireAndForgetEffect::Anchor(AnchorCommand::Release { .. })))
        .collect()
}

/// The obligation kinds of a worker: the core's, and the release of a
/// relay session ([`AnchorObligation`]) when it is `given` a relay.
pub(crate) fn obligations(given: bool) -> ObligationSet {
    let core = ObligationSet::core();
    if given {
        core.with(Box::new(AnchorObligation))
    } else {
        core
    }
}

/// `call`, whose caller's INVITE is `a_invite`, refused because the relay
/// granted it no session: its caller gets a 503 (ADR-0022).
fn refused(call: Call, a_invite: &SipRequest, config: &B2buaConfig, now_ms: i64) -> HandlerResult {
    crate::initial_invite::reject_call(
        call,
        a_invite,
        503,
        Some(NO_ANCHOR_REASON.to_string()),
        None,
        &[],
        &config.minted_final_advertisement,
        now_ms,
        TerminationCause::Admission,
    )
}
