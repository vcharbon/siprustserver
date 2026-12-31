//! The media relay anchor's hooks in a build without the `media` feature: the
//! worker is given no relay, no call carries an anchor, and each hook leaves
//! the call as it is. Each item stands in for its namesake of the feature's
//! `anchor` module, so the router reaches either through one path.

use std::time::Duration;

use call::Call;

use crate::effects::FireAndForgetEffect;
use crate::limiter::release_queue::ReleaseFlush;
use crate::router::RouterCtx;

/// Leaves `to` as it is.
pub(crate) fn carry_anchor(_from: &Call, _to: &mut Call) {}

/// Leaves `call` as it is: no relay is given, so no session is owed.
pub(crate) fn owe_from_birth(_ctx: &RouterCtx, _call: &mut Call) {}

/// Sends nothing: no call owes a relay session without the feature.
pub(crate) fn release_owed(_ctx: &RouterCtx, _call: &Call) {}

/// None: no effect is a session release without the feature.
pub(crate) fn releases_in(_effects: Vec<FireAndForgetEffect>) -> Vec<FireAndForgetEffect> {
    Vec::new()
}

/// None is: no relay is told anything without the feature.
pub(crate) fn is_statement(_effect: &FireAndForgetEffect) -> bool {
    false
}

/// Flushes nothing: no relay command is queued without the feature.
pub(crate) async fn flush(_ctx: &RouterCtx, _within: Duration) -> ReleaseFlush {
    ReleaseFlush::default()
}

/// None: no relay command is queued without the feature.
pub(crate) fn unsent(_ctx: &RouterCtx) -> usize {
    0
}
