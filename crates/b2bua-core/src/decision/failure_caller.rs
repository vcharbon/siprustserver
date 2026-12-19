//! What a failure consult is handed beside its request: the origin the
//! new-call consult was handed and the caller's INVITE, both read from the
//! call's record, so every consult of a chain, on any node, is handed the
//! same.

use call::Call;

use crate::decision::{NewCallOrigin, NewCallRequest};
use crate::initial_invite::build_request;
use crate::rules::relay::rebuild_a_leg_invite;

/// The caller of a call whose b-leg failed, as a failure consult is handed
/// it.
#[derive(Debug, Clone)]
pub struct FailureCaller {
    /// The call's pin and the transport source of its caller's INVITE.
    pub origin: NewCallOrigin,
    /// The caller's INVITE as received, read as the new-call consult reads
    /// it.
    pub invite: NewCallRequest,
}

impl FailureCaller {
    /// The caller `call`'s record states; `None` for a record whose snapshot
    /// of the caller's INVITE does not rebuild, which no call this stack
    /// builds holds.
    pub fn of(call: &Call) -> Option<Self> {
        let invite = rebuild_a_leg_invite(&call.a_leg_invite).ok()?;
        Some(Self { origin: NewCallOrigin::of(call), invite: build_request(&invite) })
    }
}
