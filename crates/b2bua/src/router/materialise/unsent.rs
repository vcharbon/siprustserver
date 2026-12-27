//! What this worker composed for an ended call and may never have sent: a
//! turn's write reaches the backup before its messages leave (ADR-0055 §3),
//! so the record of a call its primary takes back ended may be ahead of the
//! wire. With it, the finals that reach this worker for what the other owner
//! dialled.

use call::helpers::every_record;
use call::{Call, Leg, OutboundInvite};
use sip_message::SipRequest;
use sip_retransmit::timers::TIMER_B;
use sip_txn::TxnSeed;

use super::given_up_dialled::given_up_seeds;
use super::seed_images::ImageReads;
use super::seeds::{answered_seeds, drew_provisional, left_until, seeds_for};

/// The transactions the ended `call` leaves its primary, the worker
/// `ordinal`, at `now_ms`:
/// - the final of each non-INVITE request still Completed, for its sender's
///   copies (RFC 3261 §17.2.2);
/// - each non-INVITE request this worker sent and still open, the BYE of the
///   other leg above all (§17.1.2.2);
/// - the CANCEL of each INVITE this worker dialled and CANCELled, on that
///   INVITE's transaction, which takes its final: at once where the record
///   holds a provisional (§9.1), else held for one ([`cancelled_seed`]);
/// - the transaction of each dialling INVITE the other owner sent and
///   CANCELled, whose responses reach the primary (ADR-0055 §8): it sends
///   neither again ([`awaited_seed`]).
///
/// Any other request the other owner sent is that worker's to finish: its
/// answer returns there. A request received and not answered has none here: no
/// one is left to answer it.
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
    let dialled = |invite: &SipRequest| {
        let branch = invite.top_via().branch()?;
        let sent = |leg: &&Leg| leg.dialled_sent().is_some_and(|sent| sent.branch == branch);
        call.b_legs.iter().find(sent)
    };
    let open = seeds_for(call, now_ms).into_iter().filter_map(|seed| match &seed {
        TxnSeed::ClientNonInvite { request, .. } => sent_here(request).then_some(seed),
        TxnSeed::ClientInvite { invite, cancel: Some(_), .. } if sent_here(invite) => {
            let leg = dialled(invite)?;
            Some(cancelled_seed(seed, leg, now_ms))
        }
        TxnSeed::ClientInvite { invite, cancel: Some(_), .. } => {
            let leg = dialled(invite)?;
            Some(awaited_seed(seed, leg))
        }
        _ => None,
    });
    let mut seeds: Vec<_> = open.collect();
    let given_up = given_up_seeds(call, now_ms, &ImageReads::default());
    seeds.extend(given_up.into_iter().filter(|seed| match seed {
        TxnSeed::ClientGivenUp { invite, cancel, .. } => {
            sent_here(invite) || (cancel.is_some() && dialled(invite).is_some())
        }
        _ => false,
    }));
    seeds.extend(answered_seeds(call, now_ms));
    seeds
}

/// The seed of the CANCELled INVITE that dialled `leg`. A callee who rang on
/// record is sent the CANCEL alone. Another is sent the INVITE once more until
/// 64·T1 past its first copy: his provisional may have died with the worker,
/// and his transaction answers the copy (RFC 3261 §17.2.1). Later that copy
/// could ring him anew, and the CANCEL is held as a give-up holds it.
fn cancelled_seed(mut seed: TxnSeed, leg: &Leg, now_ms: i64) -> TxnSeed {
    let TxnSeed::ClientInvite { provisional, bound_ms, .. } = &mut seed else {
        return seed;
    };
    *provisional = drew_provisional(leg);
    if *provisional {
        return seed;
    }
    let sent_at = leg.outbound_invite().map_or(now_ms, |dialled| dialled.sent_at_ms);
    let timer_b_at = sent_at.saturating_add(OutboundInvite::TIMER_B_MS);
    *bound_ms = left_until(timer_b_at, OutboundInvite::TIMER_B_MS, now_ms);
    if bound_ms.is_some() {
        return seed;
    }
    held(seed)
}

/// The seed of the INVITE that dialled `leg`, sent and CANCELled by the other
/// owner, which repeats both until this worker's discharge of the call reaches it.
/// A callee who rang on record was sent the CANCEL: his final alone is awaited.
/// Another's CANCEL is held for the provisional that releases it, which comes here
/// (RFC 3261 §9.1).
fn awaited_seed(mut seed: TxnSeed, leg: &Leg) -> TxnSeed {
    match &mut seed {
        TxnSeed::ClientInvite { cancel, provisional, .. } if drew_provisional(leg) => {
            *provisional = true;
            *cancel = None;
            seed
        }
        _ => held(seed),
    }
}

/// The client INVITE `seed`, sent no more, its CANCEL held on it for 64·T1.
fn held(seed: TxnSeed) -> TxnSeed {
    match seed {
        TxnSeed::ClientInvite { invite, dest, cancel, .. } => {
            TxnSeed::ClientGivenUp { invite, dest, cancel, bound_ms: TIMER_B, takes_2xx: false }
        }
        other => other,
    }
}
