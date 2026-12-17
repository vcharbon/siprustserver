//! The INVITE header budget every draw that adds to an INVITE spends from:
//! the bytes its added headers, display names and long white-space runs take,
//! so the message stays inside the receiver's size bound with room for what a
//! proxy adds. A party's decoration of its other messages spends half of it.

use scenario_harness::head_quirks::{HeadQuirk, HeadQuirks};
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

/// Whether `extra` more bytes keep `plan`'s headers, display names and head
/// quirk runs inside `budget`.
pub(crate) fn fits(plan: &InvitePlan, budget: usize, extra: usize) -> bool {
    let headers: usize = plan.headers.iter().map(|(h, v)| header_bytes(h, v)).sum();
    let runs = plan.presentation.head_quirks.run_bytes();
    headers + plan.presentation.display_bytes() + runs + extra <= budget
}

/// `quirks`, their long run left out unless `room` holds for its bytes.
pub(crate) fn affordable(quirks: HeadQuirks, room: impl Fn(usize) -> bool) -> HeadQuirks {
    if room(quirks.run_bytes()) {
        quirks
    } else {
        quirks.without(HeadQuirk::WideSpace)
    }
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
