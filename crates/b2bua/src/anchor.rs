//! The media relay a host may give the worker ([`AnchorPort`]): a call routed
//! while one is given holds a relay session from its initial consult to its
//! end, and its descriptions name the relay's addresses (`b2bua_core::anchor`).
//! A worker given none allocates nothing, awaits nothing more and sends no
//! command: its calls carry no anchor.

use std::net::SocketAddr;

use async_trait::async_trait;
use call::{Call, TerminationCause};
use sip_message::SipRequest;

use crate::config::B2buaConfig;
use crate::effects::HandlerResult;
use crate::router::RouterCtx;
use crate::setup_budget::SetupBudget;
use crate::store::CallState;

pub use b2bua_core::anchor::{
    anchor_of, carry_anchor, AnchorCommand, AnchorSide, AnchorSideId, CallAnchor, HeldOffer,
    PartyAddress, ANCHOR_EXT,
};

/// What the relay granted a call: its name for the session and where it
/// receives each side's party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorGrant {
    pub session: String,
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

/// A media relay as the worker drives it.
#[async_trait]
pub trait AnchorPort: Send + Sync {
    /// A session of two sides for the call `call_ref`.
    async fn allocate(&self, call_ref: &str) -> Result<AnchorGrant, AnchorRefused>;

    /// Hand `command` over, after the commands handed before it; never waits
    /// for the relay.
    fn command(&self, command: AnchorCommand);
}

/// The media relay an initial consult allocates on, and the call map that
/// holds each grant from the moment it is made.
#[derive(Clone, Copy)]
pub struct Anchoring<'a> {
    port: &'a dyn AnchorPort,
    state: &'a CallState,
}

impl<'a> Anchoring<'a> {
    /// The relay `ctx`'s worker was given, `None` where it was given none.
    pub(crate) fn of(ctx: &'a RouterCtx) -> Option<Self> {
        ctx.anchor.as_deref().map(|port| Self { port, state: &ctx.state })
    }

    /// `call`, routed, holding a session allocated within `budget`, the
    /// grant also written onto `call`'s resident record, so a turn discarded
    /// after the allocation (a cap trip, a panic, a stuck poll) still ends a
    /// call owing its release. A call already holding one keeps it and
    /// allocates none.
    pub(crate) async fn allocate(
        self,
        call: &mut Call,
        budget: SetupBudget,
    ) -> Result<(), AnchorRefused> {
        if anchor_of(call).is_some() {
            return Ok(());
        }
        let grant = budget
            .bound(self.port.allocate(&call.call_ref))
            .await
            .unwrap_or_else(|| Err(AnchorRefused("the setup budget ran out".to_string())))?;
        let anchor = CallAnchor::granted(grant.session, grant.caller, grant.callee);
        b2bua_core::anchor::set_anchor(call, &anchor);
        if let Some(mut resident) = self.state.peek(&call.call_ref) {
            b2bua_core::anchor::set_anchor(&mut resident, &anchor);
            self.state.update_quiet(resident);
        }
        Ok(())
    }
}

/// `call`, whose caller's INVITE is `a_invite`, refused because the relay
/// granted it no session: its caller gets a 503 (ADR-0022).
pub(crate) fn refused(
    call: Call,
    a_invite: &SipRequest,
    config: &B2buaConfig,
    now_ms: i64,
) -> HandlerResult {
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

/// `marked`, the record of `call_ref` a turn writes over the resident one,
/// carrying the grant the resident record holds, when `ctx`'s worker was
/// given a relay.
pub(crate) fn keep_resident_grant(ctx: &RouterCtx, call_ref: &str, marked: &mut Call) {
    if ctx.anchor.is_none() {
        return;
    }
    if let Some(resident) = ctx.state.resident(call_ref) {
        carry_anchor(&resident, marked);
    }
}
