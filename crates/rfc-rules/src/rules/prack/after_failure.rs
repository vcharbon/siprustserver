//! RFC 3261 §12.3, §13.2.2.3 with RFC 3262 §4: no PRACK into an early dialog
//! the failure of its INVITE ended.

use crate::rules::{Obligation, SAME_INSTANT_US};
use crate::verdict::{Decision, Evidence, Finding, PrackAfterFailure, RuleId};
use crate::wire::WireView;

/// **A UAC sends no PRACK naming a provisional of its dialog-creating INVITE
/// once it has processed a 3xx–6xx final to that INVITE.** The final ended
/// every early dialog the INVITE created (RFC 3261 §12.3, §13.2.2.3), and a
/// PRACK rides one (RFC 3262 §4).
///
/// **The UAC's own ACK of the final is what decides it**, as in
/// [`NoCancelAfterFinal`](crate::rules::cancel::NoCancelAfterFinal): a PRACK
/// that left before that ACK may have crossed the final in flight or in the
/// UAC's receive queue, and RFC 3262 §3 has the UAS process such a PRACK.
/// The ACK of a non-2xx final rides the INVITE's branch (§17.1.1.3); a PRACK
/// sent after it is charged. A retransmission of a PRACK transaction opened
/// before it is not (§17.1.2.2), but a new PRACK naming the same provisional
/// is. A UAC whose ACK this view did not carry is never charged.
///
/// **That ACK is the transaction layer's** (§17.1.1.3): it leaves before the
/// transaction user has read the final. What calls for the PRACK may then
/// still have been queued to that user: the provisional, or, at a B2BUA that
/// passed it on, its caller's PRACK of it. Where that reached the UAC less
/// than [`SAME_INSTANT_US`] ahead of the final, the UAC sending no CANCEL in
/// between, a PRACK first sent within [`SAME_INSTANT_US`] of the ACK is
/// undecidable. Where it came earlier, or behind the final, the PRACK is
/// charged however close to the ACK.
///
/// The call that needs it: a callee sends a reliable 183 and its 4xx within a
/// millisecond, and a UAC under audit whose transaction layer ACKs on its own
/// answers with the ACK, then the PRACK of the 183. That UAC is right, and a
/// stack that holds the ACK for its user never meets the case.
///
/// A 2xx, and a re-INVITE's final, end no dialog: neither is an occasion.
/// A PRACK the sender took and passed on is undecidable: a hop is not a UAC.
///
/// Charges the PRACK's sender. Findings come out in observation order.
pub struct PrackAfterInviteFailure;

impl Obligation for PrackAfterInviteFailure {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = wire.pracks();
        let mut out = Vec::new();
        for p in &seen.pracks {
            let Some((rseq, cseq)) = p.rack else { continue };
            let invite = (p.src_agent, p.call_id, cseq);
            if !seen.failed_dialog_creating(invite) {
                continue;
            }
            let relayed = seen.relayed_prack(p);
            let head = |decision| Finding {
                rule: RuleId::PrackAfterInviteFailure,
                emitter: p.src.to_string(),
                taker: p.dst.to_string(),
                cseq,
                relayed,
                anchor: p.msg,
                decision,
            };
            let acked = seen.failure_acked(invite).filter(|(_, at)| *at < p.ts_us);
            let Some((ack_msg, ack_us)) = acked else {
                out.push(head(Decision::Compliant));
                continue;
            };
            let opened = wire
                .msgs
                .get(p.msg)
                .and_then(|m| m.via_branch.as_deref())
                .and_then(|branch| seen.prack_txn_opened(p, branch))
                .unwrap_or(p.ts_us);
            if relayed {
                out.push(head(Decision::Undecidable(
                    "the endpoint passed the PRACK on (a hop is not a UAC)",
                )));
            } else if opened < ack_us {
                out.push(head(Decision::Compliant));
            } else if opened - ack_us < SAME_INSTANT_US
                && seen.called_for_at_the_final(p, wire.msgs)
            {
                out.push(head(Decision::Undecidable(
                    "the provisional, or the caller's PRACK of it, reached the UAC within one tick of the failure (it may have waited behind the ACK)",
                )));
            } else {
                out.push(head(Decision::Violated(Evidence::PrackAfterFailure(
                    PrackAfterFailure {
                        late_prack_msg: p.msg,
                        late_prack_hop: p.hop,
                        late_prack_ts_us: p.ts_us,
                        rack_rseq: rseq,
                        final_status: seen.final_status.get(&invite).copied().unwrap_or_default(),
                        failure_ack_msg: ack_msg,
                        failure_ack_hop: wire.msgs.get(ack_msg).map_or(0, |m| m.hop),
                        failure_ack_ts_us: ack_us,
                        since_ack_us: p.ts_us - ack_us,
                    },
                ))));
            }
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}
