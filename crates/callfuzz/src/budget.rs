//! The INVITE header budget every draw that adds to an INVITE spends from:
//! the bytes its added headers and display names take, so the message stays
//! inside the receiver's size bound with room for what a proxy adds.

use scenario_harness::realcall::InvitePlan;
use sip_message::header::HeaderName;

/// The bytes one header takes on the wire: name, `": "` and CRLF.
pub(crate) fn header_bytes(name: &str, value: &str) -> usize {
    name.len() + value.len() + 4
}

/// Whether `plan` holds a header `name` names, in any casing or compact form
/// (RFC 3261 §7.3.3).
pub(crate) fn holds(plan: &InvitePlan, name: &str) -> bool {
    let name = HeaderName::from(name);
    plan.headers.iter().any(|(h, _)| name.matches(h))
}

/// Whether `extra` more bytes keep `plan`'s headers and display names inside
/// `budget`.
pub(crate) fn fits(plan: &InvitePlan, budget: usize, extra: usize) -> bool {
    let headers: usize = plan.headers.iter().map(|(h, v)| header_bytes(h, v)).sum();
    headers + plan.presentation.display_bytes() + extra <= budget
}

/// `name: value` pushed on `plan` when no header of that name is there and
/// `budget` holds it; whether it was.
pub(crate) fn try_push(plan: &mut InvitePlan, budget: usize, name: &str, value: String) -> bool {
    if holds(plan, name) || !fits(plan, budget, header_bytes(name, &value)) {
        return false;
    }
    plan.headers.push((name.to_string(), value));
    true
}
