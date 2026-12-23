//! RFC 3261 §9.1 — a CANCEL after its INVITE client transaction completed,
//! read as the UAC drove the transaction.

use crate::verdict::{Decision, Evidence, Finding, LateCancel, RuleId};
use crate::wire::WireView;

use super::super::Obligation;
use super::keys::UacKey;
use super::uac::{Emitted, UacReading};

/// **RFC 3261 §9.1 — no CANCEL once the final has landed.**
///
/// A CANCEL cancels a client transaction still in flight. Once a final response
/// has arrived the INVITE transaction is completed (§17.1.1.2) and the CANCEL
/// names no transaction the server still holds, so it draws a 481 (§9.2) and
/// changes nothing.
///
/// **The occasion is the INVITE transaction as its UAC drove it** — the call,
/// the top-Via branch and sent-by the CANCEL reuses, and DIRECTION, the reading
/// [`No200AfterCancel`](super::No200AfterCancel) uses from the other side. A final that ended an
/// earlier attempt on the same Call-ID and CSeq number completed a different
/// transaction and says nothing about this CANCEL.
///
/// **The emitter's own ACK is what decides it.** A final observed just before
/// the CANCEL may have crossed it in flight, and a capture point away from the
/// emitter can order the two wrongly; an ACK the EMITTER sent for that final
/// cannot have crossed anything. A non-2xx final's ACK rides the INVITE's
/// branch (§17.1.1.3). A 2xx's ACK is its own transaction in the dialog the
/// 2xx made (§13.2.2.4): the 2xx's CSeq number and To tag, on a branch the
/// emitter sent no INVITE on — an ACK on an INVITE's branch acknowledges that
/// INVITE's non-2xx.
/// So the rule charges only a CANCEL sent after the emitter had ACKed the
/// final, and every other ordering is compliant — under-reporting the racy half
/// rather than charging a crossing.
///
/// An INVITE this vantage never saw the emitter send on the branch ahead of
/// the CANCEL makes no occasion. Findings come out in observation order.
///
/// Charges the CANCEL's sender.
pub struct NoCancelAfterFinal;

impl Obligation for NoCancelAfterFinal {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = UacReading::of(wire.msgs);
        let mut out = Vec::new();
        for (key, txn) in &seen.txns {
            for cancel in &txn.cancels {
                let Some(invite) = txn.invites.iter().rev().find(|i| i.msg < cancel.msg) else {
                    continue;
                };
                let finding = |decision| Finding {
                    rule: RuleId::NoCancelAfterFinal,
                    emitter: key.emitter.to_string(),
                    taker: cancel.taker.to_string(),
                    cseq: wire.msgs[cancel.msg].cseq,
                    relayed: false,
                    anchor: cancel.msg,
                    decision,
                };
                out.push(finding(match completed(&seen, key, invite, cancel) {
                    None => Decision::Compliant,
                    Some(evidence) => Decision::Violated(evidence),
                }));
            }
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}

/// The proof that `cancel` left after its own transaction had completed: the
/// final the emitter took on the branch, and the ACK it sent for that final
/// before cancelling. `None` wherever either is missing or out of order, which
/// is every compliant CANCEL and every crossing this vantage cannot separate.
fn completed(
    seen: &UacReading<'_>,
    key: &UacKey<'_>,
    invite: &Emitted<'_>,
    cancel: &Emitted<'_>,
) -> Option<Evidence> {
    let (fin, ack) = seen.acked_final(key, invite.msg, cancel.msg)?;
    Some(Evidence::LateCancel(LateCancel {
        cancel_msg: cancel.msg,
        cancel_hop: cancel.hop,
        cancel_ts_us: cancel.ts_us,
        invite_msg: invite.msg,
        invite_hop: invite.hop,
        invite_ts_us: invite.ts_us,
        final_msg: fin.msg,
        final_hop: fin.hop,
        final_ts_us: fin.ts_us,
        final_status: fin.status,
        ack_msg: ack.msg,
        ack_hop: ack.hop,
        ack_ts_us: ack.ts_us,
        since_final_us: cancel.ts_us.saturating_sub(fin.ts_us),
    }))
}
