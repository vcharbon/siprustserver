//! What a call's record names of its non-INVITE requests and of the requests it
//! answered: the transactions a copy of a request meets, read off the record alone.

use call::{AnsweredRequest, Call, RequestRecord};
use sip_message::header::same_branch;

use super::seeds::{invite_record, pending_via};

/// Whether `call` holds a non-INVITE request in flight on a dialog, other
/// than the keepalive: a relay or a request of its own awaiting its final, or
/// a request received and owed one — a transaction a copy serves, which the
/// party that began it may never repeat. The keepalive is left out: every
/// quiet dialog sends one, and taking each over is the stale-CSeq storm
/// ADR-0014 D1 avoids.
pub(in crate::router) fn names_request_in_flight(call: &Call) -> bool {
    call::helpers::every_record(call).any(|(_, _, r)| !invite_record(r) && !r.is_keepalive())
}

/// The non-INVITE record of `call` whose received half `branch` names: a
/// request a relay was made for, or one held for a later final. A copy of it
/// is no new request.
pub(in crate::router) fn received_record<'a>(
    call: &'a Call,
    branch: &str,
) -> Option<&'a RequestRecord> {
    if branch.is_empty() {
        return None;
    }
    call::helpers::every_record(call)
        .filter(|(_, _, r)| !r.is_own() && !invite_record(r))
        .find(|(_, _, r)| names(r, branch))
        .map(|(_, _, r)| r)
}

/// The `method` request `call` answered on `branch` at most 64·T1 before
/// `now_ms`: a copy of it is no new request (RFC 3261 §17.2.1, §17.2.2).
pub(in crate::router) fn answered_on<'a>(
    call: &'a Call,
    branch: &str,
    method: &str,
    now_ms: i64,
) -> Option<&'a AnsweredRequest> {
    if branch.is_empty() {
        return None;
    }
    let mut answered = call.answered.iter().filter(|a| a.completed_at(now_ms));
    answered.find(|a| same_branch(&a.branch, branch) && a.method == method)
}

/// `call` without the relay a copy of its originator's request on `branch`
/// supersedes: the relay's final returns to another node, so the copy is
/// relayed afresh and that relay settles nothing here.
pub(in crate::router) fn drop_superseded(mut call: Call, branch: &str) -> Call {
    let superseded = |r: &RequestRecord| r.is_relay() && names(r, branch);
    for leg in std::iter::once(&mut call.a_leg).chain(call.b_legs.iter_mut()) {
        for d in leg.dialogs.iter_mut() {
            d.requests.retain(|r| !superseded(r));
        }
    }
    call
}

/// Whether the request `r` records arrived on `branch`, compared ignoring case
/// (RFC 3261 §7.3.1).
fn names(r: &RequestRecord, branch: &str) -> bool {
    pending_via(r).is_some_and(|v| v.branch().is_some_and(|b| same_branch(b, branch)))
}
