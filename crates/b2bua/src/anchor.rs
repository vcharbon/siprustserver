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
use crate::setup_budget::SetupBudget;

pub use b2bua_core::anchor::{
    anchor_of, carry_anchor, AnchorCommand, AnchorSide, AnchorSideId, CallAnchor, ANCHOR_EXT,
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

/// `call`, routed, holding a session of `port` allocated within `budget`;
/// `call` as it is where no port is given. A relay that grants none in time
/// refuses the call: its caller gets a 503 (ADR-0022).
pub(crate) async fn allocate(
    port: Option<&dyn AnchorPort>,
    mut call: Call,
    a_invite: &SipRequest,
    config: &B2buaConfig,
    budget: SetupBudget,
    now_ms: i64,
) -> Result<Call, Box<HandlerResult>> {
    let Some(port) = port else { return Ok(call) };
    match budget.bound(port.allocate(&call.call_ref)).await {
        Some(Ok(grant)) => {
            let anchor = CallAnchor::granted(grant.session, grant.caller, grant.callee);
            b2bua_core::anchor::set_anchor(&mut call, &anchor);
            Ok(call)
        }
        Some(Err(_)) | None => Err(Box::new(crate::initial_invite::reject_call(
            call,
            a_invite,
            503,
            Some(NO_ANCHOR_REASON.to_string()),
            None,
            &[],
            &config.minted_final_advertisement,
            now_ms,
            TerminationCause::Admission,
        ))),
    }
}
