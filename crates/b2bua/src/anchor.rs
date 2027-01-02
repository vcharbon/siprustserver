//! The media relay a host may give the worker ([`MediaRelay`]): a call routed
//! while one is given holds a relay session from its initial consult to its
//! end, and its descriptions name the relay's addresses (`b2bua_core::anchor`).
//! The session is named from the call ([`session_name`]) and owed from its
//! creation write, so any node holding the record releases it, by name, with
//! or without the grant. The worker drives the relay through the media port
//! ([`AnchorPort`]): a call's opening is awaited within its own bound and a
//! breaker (`opening`, `breaker`), every other command goes through the
//! worker's command queue (`queue`), under the [`RelayBounds`] the host
//! gives. The relay's notices that it let a session go reach the worker
//! through the inbox the host gives with the relay ([`NoticeInbox`]), and end
//! the call the session names. Each release the queue settles leaves a media
//! record ([`MediaRecord`]) in the sink the host gives with the relay, written
//! off the call's path (`record`). A worker given none opens nothing, awaits
//! nothing more and sends no command: its calls carry no anchor.

use std::time::Duration;

use b2bua_core::anchor::{disown_session, grant_session, owe_session};
use call::features::FeatureActivations;
use call::{Call, TerminationCause};
use sip_message::SipRequest;

use crate::config::B2buaConfig;
use crate::effects::{FireAndForgetEffect, HandlerResult};
use crate::initial_invite::Initial;
use crate::limiter::release_queue::ReleaseFlush;
use crate::obligations::ObligationSet;
use crate::router::RouterCtx;
use crate::setup_budget::SetupBudget;

mod breaker;
#[cfg(test)]
mod drain_tests;
pub(crate) mod gone;
mod key_counts;
pub(crate) mod keys;
mod notices;
mod opening;
mod port;
mod queue;
mod record;
mod relay;
mod renewing;
mod statistics;

pub use b2bua_core::anchor::{
    anchor_of, carry_anchor, session_name, session_owed, AnchorCommand, AnchorObligation,
    AnchorSide, AnchorSideId, CallAnchor, Crossing, Direction, Far, FarKeys, FarSecurity,
    HeldOffer, KeyRef, KeysRefused, MediaBeforeAnswer, MediaInterfaces, MediaProfile,
    MediaSecurity, MediaSource, MediaSources, NoticeAddress, OurKey, PartyAddress, PartyKey,
    Release, SecuredSide, SideMedia, SideSecurity, SrtpSuite, Statement, Told, ToldKeys,
    Unaddressed, Unbuilt, ANCHOR_EXT, EARLY_DIALOGS_TRACKED, FOREIGN_FAMILY_REASON,
};
pub use gone::{session_gone, GoneOutcome, GoneSource, SessionsGone};
pub use key_counts::{KeyRenewals, KeysRefusedCounts};
pub use notices::{notice_channel, NoticeDropped, NoticeInbox, NoticeSender};
pub use port::{
    AnchorGrant, AnchorPort, AnchorRefused, Answer, GrantedKeys, Open, OpenSide, Probe, RelayKey,
    Renew, SessionReport, SideReport, Tally, Unreachable,
};
pub use queue::{RelayBacklog, RelayCounts};
pub use record::{
    MediaRecord, MediaRecordSink, RecordRefused, SessionEnd, SideRecord, DEFAULT_RECORD_BOUND,
};
pub(crate) use relay::WorkerRelay;
pub use relay::{InvalidRelayBounds, MediaRelay, RelayBounds, GIVEN_UP_RECORDS};
pub use statistics::{
    Dropped, JitterMicros, Numbers, Reported, RtpStatistics, SideStatistics, SourceStatistics,
    StreamStatistics,
};

/// The reason phrase of the 503 a call the relay granted no session gets.
pub const NO_ANCHOR_REASON: &str = "Service Unavailable - no media relay session";

/// The media relay an initial consult opens on.
#[derive(Clone, Copy)]
pub struct Anchoring<'a> {
    relay: &'a WorkerRelay,
    /// The consult runs in the turn the call is born in: no consult asked
    /// the relay for its session before.
    birth: bool,
}

impl<'a> Anchoring<'a> {
    /// The relay `ctx`'s worker was given, for the consult of the turn a
    /// call is born in; `None` where it was given none.
    pub(crate) fn at_birth(ctx: &'a RouterCtx) -> Option<Self> {
        ctx.anchor.as_ref().map(|relay| Self { relay, birth: true })
    }

    /// The relay `ctx`'s worker was given, for the consult of a call an
    /// earlier owner's consult may have opened for; `None` where it was
    /// given none.
    pub(crate) fn resumed(ctx: &'a RouterCtx) -> Option<Self> {
        ctx.anchor.as_ref().map(|relay| Self { relay, birth: false })
    }

    /// `call`, routed by `features`, holding its session, opened within
    /// `budget` with each side on the interface they name, else on the relay's
    /// choice, and secured as they state, else plain; the relay's keys are held
    /// by the worker, the call naming each by its handle.
    /// The call owes the release whatever the relay answers; a birth consult
    /// refused before the relay was asked owes none. A resumed consult opens on
    /// the interfaces its own route states, whatever an earlier owner's named.
    pub(crate) async fn allocate(
        self,
        call: &mut Call,
        features: &FeatureActivations,
        budget: SetupBudget,
    ) -> Result<(), AnchorRefused> {
        let pair = self.relay.pair();
        owe_session(call, pair);
        let open = opening(session_name(call), pair, features);
        let on = MediaInterfaces {
            caller: open.caller.interface.clone(),
            callee: open.callee.interface.clone(),
        };
        match self.relay.open(open, budget).await {
            Ok(grant) => {
                let keys_sealed = self.relay.keys().is_some();
                let granted =
                    CallAnchor::granted(grant.caller, grant.callee).on(MediaInterfaces::default());
                let _ = on;
                let mut granted = CallAnchor { keys_sealed, ..granted };
                let secured = features.media_security.as_ref();
                let sides = [
                    (AnchorSideId::Caller, secured.map(|s| &s.caller), &grant.keys.caller),
                    (AnchorSideId::Callee, secured.map(|s| &s.callee), &grant.keys.callee),
                ];
                for (side, security, keys) in sides {
                    if let Some(suites) = security.and_then(SideSecurity::suites) {
                        let ours = self.held(session_name(call), side, suites, keys);
                        granted = granted.with_keys(side, ours);
                    }
                }
                grant_session(call, pair, &granted);
                Ok(())
            }
            Err(refused) => {
                if self.birth && !refused.asked {
                    disown_session(call);
                }
                Err(refused.why)
            }
        }
    }

    /// `keys`, granted `side` of `session` for `suites`, held by the worker,
    /// as the call names them.
    fn held(
        &self,
        session: &str,
        side: AnchorSideId,
        suites: &[SrtpSuite],
        keys: &[RelayKey],
    ) -> Vec<OurKey> {
        let table = self.relay.keys();
        table.map(|table| table.grant_all(session, side, suites, keys)).unwrap_or_default()
    }
}

/// The opening of the session `session` on `pair`, each side on the
/// interface `features` name for it, secured as they state: the only opening a call's session
/// is asked with, so a side's interface and security are those the
/// consult that opened it stated.
fn opening(session: &str, pair: &str, features: &FeatureActivations) -> Open {
    let mut open = Open::new(session, pair);
    if let Some(MediaInterfaces { caller, callee }) = &features.media_interfaces {
        open.caller.interface.clone_from(caller);
        open.callee.interface.clone_from(callee);
    }
    if let Some(MediaSecurity { caller, callee }) = &features.media_security {
        open.caller.security.clone_from(caller);
        open.callee.security.clone_from(callee);
    }
    open
}

/// `treated`, the treatment of the call whose caller's INVITE is
/// `a_invite`, once `anchor`, the relay the worker was given, granted a
/// routed call its session within `budget`, on the relay interfaces its
/// route states, so the INVITE the route dials names the relay. An offer
/// whose media keys are refused gets a 488, the relay not asked. A route the
/// relay grants no session is refused ([`refused`]), its session still owed
/// unless the birth turn's opening was refused before the relay was asked. A
/// final the call's birth turn treats it with owes no session; a final of a
/// later consult still owes the one an earlier consult may have allocated.
/// Any treatment of a worker given no relay stands as it is.
pub(crate) async fn allocated(
    anchor: Option<Anchoring<'_>>,
    treated: Initial,
    a_invite: &SipRequest,
    config: &B2buaConfig,
    now_ms: i64,
    budget: SetupBudget,
) -> Initial {
    match (anchor, treated) {
        (Some(anchoring), Initial::Route { mut call, route }) => {
            if let Some(why) = keys_refused(&anchoring, &route.features, a_invite) {
                anchoring.relay.queue().count_keys_refused(AnchorSideId::Caller, why);
                let mut call = *call;
                if anchoring.birth {
                    disown_session(&mut call);
                }
                let refused = not_acceptable(call, a_invite, config, now_ms, why.reason());
                return Initial::Final(Box::new(refused));
            }
            match anchoring.allocate(&mut call, &route.features, budget).await {
                Ok(()) if out_of_reach(&call, a_invite) => {
                    Initial::Final(Box::new(unreachable(*call, a_invite, config, now_ms)))
                }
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
    if let Some(relay) = &ctx.anchor {
        owe_session(call, relay.pair());
    }
}

/// Release, with no turn, the session `call`'s record owes, on the relay
/// `ctx`'s worker was given: the release of an ended body met here, behind
/// the gates its limiter key's release passed. A record owing none, or a
/// worker given no relay, sends nothing.
pub(crate) fn release_owed(ctx: &RouterCtx, call: &Call) {
    let Some(relay) = &ctx.anchor else { return };
    if session_owed(call) {
        relay.hand_over(AnchorCommand::Release(Release::of(call)));
    }
}

/// The session releases among `effects`, a deferred end's: what leaves with
/// its wire when its primary is read dead, as its limiter keys do.
pub(crate) fn releases_in(effects: Vec<FireAndForgetEffect>) -> Vec<FireAndForgetEffect> {
    effects
        .into_iter()
        .filter(|e| matches!(e, FireAndForgetEffect::Anchor(AnchorCommand::Release(_))))
        .collect()
}

/// Whether `effect` tells the relay where a side's party is, or that it is
/// nowhere: every relay command but a session's release.
pub(crate) fn is_statement(effect: &FireAndForgetEffect) -> bool {
    matches!(effect, FireAndForgetEffect::Anchor(c) if !matches!(c, AnchorCommand::Release(_)))
}

/// A planned exit's last send of the commands queued for the relay `ctx`'s
/// worker was given, within `within`; a worker given none flushes nothing.
pub(crate) async fn flush(ctx: &RouterCtx, within: Duration) -> ReleaseFlush {
    match &ctx.anchor {
        Some(relay) => relay.flush(within).await,
        None => ReleaseFlush::default(),
    }
}

/// The commands queued for the relay `ctx`'s worker was given that a flush
/// still has to send; none for a worker given none.
pub(crate) fn unsent(ctx: &RouterCtx) -> usize {
    ctx.anchor.as_ref().map_or(0, WorkerRelay::unsent)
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

/// Why the offer of `a_invite` is refused for its media keys on a call routed
/// by `features`: a worker that seals no key refuses none.
fn keys_refused(
    anchoring: &Anchoring<'_>,
    features: &FeatureActivations,
    a_invite: &SipRequest,
) -> Option<KeysRefused> {
    anchoring.relay.keys()?;
    let security = features.media_security.as_ref().map(|security| &security.caller);
    let plain = SideSecurity::Plain;
    b2bua_core::anchor::first_offer_refused(security.unwrap_or(&plain), a_invite.sdp()?)
}

/// `call`, whose caller's INVITE is `a_invite`, ended with a 488 (RFC 3261
/// §21.4.26) for `reason`: the relay cannot carry the media she offers as she
/// offers it.
fn not_acceptable(
    call: Call,
    a_invite: &SipRequest,
    config: &B2buaConfig,
    now_ms: i64,
    reason: String,
) -> HandlerResult {
    crate::initial_invite::reject_call(
        call,
        a_invite,
        488,
        Some(reason),
        None,
        &[],
        &config.minted_final_advertisement,
        now_ms,
        TerminationCause::Admission,
    )
}

/// Whether the offer of `a_invite` states its anchored stream at an address
/// the side the relay granted `call` facing the caller cannot reach
/// ([`b2bua_core::anchor::offer_out_of_reach`]).
fn out_of_reach(call: &Call, a_invite: &SipRequest) -> bool {
    a_invite.sdp().is_some_and(|sdp| b2bua_core::anchor::offer_out_of_reach(call, sdp))
}

/// `call`, whose caller's INVITE is `a_invite`, refused because its offer
/// states an address of a family the relay's side facing her lacks: her
/// caller gets a 488 (RFC 3261 §21.4.26), the session the relay granted
/// released at the call's end.
fn unreachable(
    call: Call,
    a_invite: &SipRequest,
    config: &B2buaConfig,
    now_ms: i64,
) -> HandlerResult {
    not_acceptable(call, a_invite, config, now_ms, FOREIGN_FAMILY_REASON.to_string())
}
