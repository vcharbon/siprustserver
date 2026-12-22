//! What this worker composed for an ended call and may never have sent: a
//! turn's write reaches the backup before its messages leave (ADR-0055 §3),
//! so the record of a call its primary takes back ended may be ahead of the
//! wire.

use call::helpers::every_record;
use call::Call;
use sip_message::SipRequest;
use sip_txn::TxnSeed;

use super::super::owed_final::timer_h_left;
use super::seeds::{answered_seeds, seeds_for};

/// The transactions the ended `call` leaves its primary, the worker
/// `ordinal`, at `now_ms`:
/// - the final of each non-INVITE request still Completed, for its sender's
///   copies (RFC 3261 §17.2.2);
/// - each non-INVITE request this worker sent and still open, the BYE of the
///   other leg above all (§17.1.2.2);
/// - each dialling INVITE this worker sent and CANCELled, its CANCEL held on
///   it (§9.1), within Timer H of the call's end: past it the callee's
///   transaction may be over, and the INVITE would ring it anew.
///
/// A request the other owner sent is that worker's to finish: its answer
/// returns there (ADR-0055 §8). A request received and not answered has none
/// here: no one is left to answer it.
pub(in crate::router) fn last_turn_seeds(call: &Call, ordinal: &str, now_ms: i64) -> Vec<TxnSeed> {
    let legs = std::iter::once(&call.a_leg).chain(&call.b_legs);
    let branches: Vec<&str> = legs
        .filter_map(|leg| leg.invite.as_ref())
        .chain(every_record(call).map(|(_, _, record)| record))
        .filter(|record| record.relayed_by.ordinal == ordinal)
        .filter_map(|record| record.sent.as_ref())
        .map(|sent| sent.branch.as_str())
        .collect();
    let sent_here =
        |request: &SipRequest| request.top_via().branch().is_some_and(|b| branches.contains(&b));
    let still_dialled = timer_h_left(call, now_ms).is_some();
    let mut seeds = seeds_for(call, now_ms);
    seeds.retain(|seed| match seed {
        TxnSeed::ClientNonInvite { request, .. } => sent_here(request),
        TxnSeed::ClientInvite { invite, cancel: Some(_), .. } => still_dialled && sent_here(invite),
        _ => false,
    });
    seeds.extend(answered_seeds(call, now_ms));
    seeds
}
