//! What this worker composed for an ended call and may never have sent: a
//! turn's write reaches the backup before its messages leave (ADR-0055 §3),
//! so the record of a call its primary takes back ended may be ahead of the
//! wire.

use call::helpers::every_record;
use call::Call;
use sip_message::SipRequest;
use sip_txn::TxnSeed;

use super::seeds::{answered_seeds, seeds_for};

/// The transactions the ended `call` leaves its primary, the worker
/// `ordinal`, at `now_ms`:
/// - the final of each non-INVITE request still Completed, for its sender's
///   copies (RFC 3261 §17.2.2);
/// - each non-INVITE request this worker sent and still open, the BYE of the
///   other leg above all (§17.1.2.2);
/// - the CANCEL of each INVITE this worker dialled and CANCELled that drew a
///   provisional (§9.1), on that INVITE's transaction, which takes its final.
///   No INVITE is sent again: past the callee's transaction it would ring
///   anew. With no provisional on record nothing leaves for that leg.
///
/// A request the other owner sent is that worker's to finish: its answer
/// returns there (ADR-0055 §8). A request received and not answered has none
/// here: no one is left to answer it.
pub(in crate::router) fn unsent_seeds(call: &Call, ordinal: &str, now_ms: i64) -> Vec<TxnSeed> {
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
    let rang = |invite: &SipRequest| {
        call.b_legs.iter().any(|leg| {
            leg.outbound_invite().is_some_and(|dialled| dialled.last_provisional.is_some())
                && leg
                    .invite
                    .as_ref()
                    .and_then(|record| record.sent.as_ref())
                    .is_some_and(|sent| invite.top_via().branch() == Some(sent.branch.as_str()))
        })
    };
    let mut seeds = seeds_for(call, now_ms);
    seeds.retain_mut(|seed| match seed {
        TxnSeed::ClientNonInvite { request, .. } => sent_here(request),
        TxnSeed::ClientInvite { invite, cancel: Some(_), provisional, .. } => {
            *provisional = rang(invite);
            *provisional && sent_here(invite)
        }
        _ => false,
    });
    seeds.extend(answered_seeds(call, now_ms));
    seeds
}
