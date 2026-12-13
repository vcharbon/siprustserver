//! The PRACK's own transaction (RFC 3262 §3): who answers it, and with what.

use crate::verdict::{Decision, Evidence, Finding, RuleId};
use crate::wire::WireView;

use crate::rules::Obligation;

use super::reading::Reading;
use super::records::{Served, TxnKey};

/// **RFC 3262 §3 — a PRACK matching nothing local is forwarded, not
/// absorbed.** A proxy holds no reliable-provisional state, so a PRACK naming
/// an `RSeq` it never carried is one it has no standing to answer: swallowing
/// it strands the UAS retransmitting a provisional whose acknowledgement
/// stopped one hop short.
///
/// The occasion is ONE PRACK the endpoint TOOK, and it is charged to that
/// endpoint. Either half discharges it: an `RSeq` the endpoint had itself taken
/// on a provisional of the call (the PRACK is answerable locally), or the same
/// `RAck` triple going back out (it was forwarded). An unreadable `RAck` names
/// nothing to match against.
pub struct UnmatchedPrackProxied;

impl Obligation for UnmatchedPrackProxied {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = Reading::of(wire.msgs);
        let mut out = Vec::new();
        for p in &seen.pracks {
            let head = |decision| Finding {
                rule: RuleId::UnmatchedPrackProxied,
                emitter: p.dst.to_string(),
                taker: p.src.to_string(),
                cseq: p.rack_triple.as_ref().map_or(0, |(_, cseq, _)| *cseq),
                relayed: false,
                anchor: p.msg,
                decision,
            };
            let Some(triple) = p.rack_triple.as_ref() else {
                out.push(head(Decision::Undecidable("the PRACK carries no readable RAck")));
                continue;
            };
            let known: Vec<u64> = seen
                .rseqs_taken
                .get(&(p.dst_agent, p.call_id))
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            let forwarded = seen.pracks.iter().any(|q| {
                q.src_agent == p.dst_agent
                    && q.call_id == p.call_id
                    && q.rack_triple.as_ref() == Some(triple)
            });
            let (rseq, cseq, method) = triple;
            out.push(head(if known.contains(rseq) || forwarded {
                Decision::Compliant
            } else {
                Decision::Violated(Evidence::PrackAbsorbed {
                    absorbed_prack_msg: p.msg,
                    absorbed_prack_hop: p.hop,
                    absorbed_prack_ts_us: p.ts_us,
                    rack_rseq: *rseq,
                    rack_cseq: *cseq,
                    rack_method: method.clone(),
                    known_rseqs: known,
                })
            }));
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}

/// **RFC 3262 §3 — a PRACK draws 2xx on a match and 481 without one.** The
/// answer is the UAS's own `RSeq` state read back: a 2xx tells the UAC the
/// provisional is acknowledged and the retransmissions stop; a 481 tells it the
/// transaction it named does not exist here. Any other status leaves the UAC
/// unable to tell which happened.
///
/// The occasion is the FIRST response the endpoint sent on the PRACK's server
/// transaction — a retransmission repeats that answer rather than giving a
/// second. `matched` is the whole §7.2 `RAck` within the early dialog the
/// PRACK names (§5): the method `INVITE`, and the `(RSeq, CSeq-num)` pair of a
/// provisional the UAS had sent reliably in THAT dialog — from the address
/// that took the PRACK, or to the PRACK's sender from its other address (the
/// PRACK reaches it at its Contact, §4) — as of the PRACK's
/// ARRIVAL and still held unacknowledged — an `RSeq` it sends afterwards was
/// not yet its to acknowledge, one an earlier-arriving PRACK of another
/// transaction drew a 2xx for left the unacknowledged list as that PRACK
/// arrived, whenever its 2xx left (§3), the right `RSeq`
/// under another INVITE's CSeq names nothing, and a sibling fork's number
/// names nothing here (§3, errata 4600). A matched PRACK reaching the UAS
/// after its INVITE or its dialog ended ([`ended_before`]) may also draw the
/// 481 of a transaction or dialog that is over (RFC 3261 §12.2.2), and one
/// whose CSeq went backwards there (a later request of the dialog arrived
/// first) the 500 of a request out of order (§12.2.2). Wherever a 481 is
/// honoured, so is a 487. Charges the UAS. A PRACK the strict
/// reading refuses ([`crate::Msg::refused`]) owes its 400 instead and is no
/// occasion.
pub struct Prack2xxOr481;

impl Obligation for Prack2xxOr481 {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = Reading::of(wire.msgs);
        let mut out = Vec::new();
        for (key, list) in &seen.answers {
            let Some(prack) = seen
                .served
                .get(key)
                .filter(|s| s.method.eq_ignore_ascii_case("PRACK") && !wire.msgs[s.msg].refused)
            else {
                continue;
            };
            let Some(a) = list.iter().find(|a| a.answers("PRACK")) else { continue };
            let head = |decision| Finding {
                rule: RuleId::Prack2xxOr481,
                emitter: key.uas.to_string(),
                taker: a.taker.to_string(),
                cseq: a.cseq,
                relayed: false,
                anchor: a.msg,
                decision,
            };
            let Some(rack) = prack.rack else {
                out.push(head(Decision::Undecidable(
                    "the PRACK this response answers carries no readable RAck",
                )));
                continue;
            };
            let matched = rack.on_invite
                && seen
                    .reliably_sent_before(
                        key.uas,
                        prack.client,
                        key.call_id,
                        prack.dialog,
                        prack.ts_us,
                    )
                    .contains(&(rack.rseq, rack.cseq))
                && !acknowledged_before(&seen, key, prack);
            let ended = ended_before(&seen, wire, key, prack, rack.cseq);
            let honoured = match (matched, ended) {
                (true, true) => (200..300).contains(&a.status) || ends_nothing_named(a.status),
                (true, false) => (200..300).contains(&a.status),
                (false, _) => ends_nothing_named(a.status),
            } || (a.status == 500 && out_of_order(&seen, wire, key, prack));
            out.push(head(if honoured {
                Decision::Compliant
            } else {
                Decision::Violated(Evidence::PrackAnsweredWrongly {
                    prack_answer_msg: a.msg,
                    prack_answer_hop: a.hop,
                    prack_answer_ts_us: a.ts_us,
                    status: a.status,
                    answered_prack_msg: prack.msg,
                    rack_rseq: rack.rseq,
                    rack_matched: matched,
                    branch: key.branch.to_string(),
                })
            }));
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}

/// Whether `status` answers a PRACK naming nothing live: the 481 RFC 3262 §3
/// asks, or a 487, the request terminated, which settles nothing either.
fn ends_nothing_named(status: u16) -> bool {
    status == 481 || status == 487
}

/// Whether, by `prack`'s arrival, a BYE on its dialog had left or reached the
/// UAS of `key`, or the INVITE of CSeq number `invite_cseq` its sender opened
/// had ended: a 3xx-6xx final for it had reached the sender, or the sender had
/// sent its CANCEL (RFC 3261 §9.1: the CANCEL's CSeq number is the INVITE's).
/// A 2xx ends no call: the provisional it follows is still owed its 2xx.
fn ended_before(
    seen: &Reading<'_>,
    wire: &WireView<'_>,
    key: &TxnKey<'_>,
    prack: &Served<'_>,
    invite_cseq: u32,
) -> bool {
    let uac = seen.parties.sent_by(&wire.msgs[prack.msg]);
    let invite = (uac, key.call_id, invite_cseq);
    let failed = seen.final_status.get(&invite).is_some_and(|status| *status >= 300);
    [
        seen.bye_ended_at.get(&(key.uas, key.call_id, prack.dialog)),
        seen.final_at.get(&invite).filter(|_| failed),
        seen.cancelled_at.get(&invite),
    ]
    .into_iter()
    .flatten()
    .any(|at| *at <= prack.ts_us)
}

/// Whether the UAS of `key` had taken a request of a higher CSeq on `prack`'s
/// dialog before `prack` arrived: the PRACK's CSeq goes backwards there, and
/// the dialog owes it the 500 of a request out of order (RFC 3261 §12.2.2)
/// before any PRACK processing.
fn out_of_order(
    seen: &Reading<'_>,
    wire: &WireView<'_>,
    key: &TxnKey<'_>,
    prack: &Served<'_>,
) -> bool {
    let cseq = wire.msgs[prack.msg].cseq;
    seen.served.iter().any(|(other, s)| {
        other.uas == key.uas
            && other.call_id == key.call_id
            && s.dialog == prack.dialog
            && s.ts_us < prack.ts_us
            && wire.msgs[s.msg].cseq > cseq
    })
}

/// Whether a PRACK of another transaction naming the same `RAck` in the same
/// dialog reached the UAS of `key`, at any of its sockets, before `prack` did
/// and drew its 2xx, at any time: the provisional left the unacknowledged list
/// as that PRACK arrived (RFC 3262 §3).
fn acknowledged_before(seen: &Reading<'_>, key: &TxnKey<'_>, prack: &Served<'_>) -> bool {
    seen.served.iter().any(|(other, earlier)| {
        seen.parties.same(key.call_id, other.uas, key.uas)
            && other.call_id == key.call_id
            && other.branch != key.branch
            && earlier.method.eq_ignore_ascii_case("PRACK")
            && earlier.dialog == prack.dialog
            && earlier.rack == prack.rack
            && earlier.ts_us < prack.ts_us
            && seen.answers.get(other).is_some_and(|list| {
                list.iter().any(|a| a.answers("PRACK") && (200..300).contains(&a.status))
            })
    })
}
