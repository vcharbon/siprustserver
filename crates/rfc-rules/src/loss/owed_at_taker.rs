//! A message owed at a taker and missing from its record: the owed message
//! lost on its way, or the message that owed it never taken.

use super::facts::{Datagram, Ident, LossFacts};
use super::Explanation;

/// **RFC 3261 §13.2.2.4: the UAC ACKs every 2xx that confirms a dialog**, and
/// its transaction every other final (§17.1.1.3). The UAS's record holds
/// `final_`, the final it sent, and no ACK to it. The UAC's first ACK answers
/// every copy of the final it took before it, and it ACKs again each copy it
/// takes after. Explained where every copy was lost toward the UAC (§13.3.1.4:
/// it took none, so it owed none), or the ACKs to that INVITE CSeq on that
/// dialog lost toward the UAS outnumber the copies the UAC took after the
/// first ACK. A copy the network duplicated and the sender's record states
/// once counts once.
pub fn ack_missing(facts: &LossFacts, final_: &Ident) -> Explanation {
    let ack = |d: &Datagram| {
        d.ident.is_request("ACK")
            && d.ident.call_id == final_.call_id
            && d.ident.cseq == final_.cseq
            && d.ident.to_tag == final_.to_tag
    };
    let acks_lost = facts.lost_count(&final_.dst, &final_.src, ack);
    let taken = facts.taken(final_);
    let none_taken = taken.as_ref().is_some_and(Vec::is_empty);
    let again = match (facts.first_at(&final_.dst, &final_.src, ack), taken) {
        (Some(first), Some(copies)) => copies.into_iter().filter(|&at| at > first).count(),
        _ => 0,
    };
    Explanation::told(none_taken || acks_lost > again)
}

/// **RFC 3515 §2.4.4: an agent that accepted a REFER sends a NOTIFY on its
/// subscription at once.** The subscriber's record holds `accepted`, the 2xx
/// to its REFER, and no NOTIFY on that dialog. Explained where a NOTIFY on the
/// dialog, from the 2xx's sender toward the subscriber, was lost.
pub fn notify_missing(facts: &LossFacts, accepted: &Ident) -> Explanation {
    Explanation::told(facts.lost(&accepted.src, &accepted.dst, |d| {
        d.ident.is_request("NOTIFY") && d.ident.dialog() == accepted.dialog()
    }))
}

/// **RFC 3262 §4, §7.2: the UAC PRACKs every reliable provisional, its RAck
/// naming the provisional's RSeq and its INVITE's CSeq.** The UAS's record
/// holds `provisional`, the reliable provisional of RSeq `rseq` it sent, and no
/// PRACK to it. Explained where a PRACK whose RAck names it was lost toward the
/// UAS, or every copy of the provisional was lost toward the UAC: it took none,
/// so it owed none. Its copies are those of its RSeq; another reliable
/// provisional to the INVITE carries another. One PRACK answers every copy:
/// the UAC discards the retransmissions of a provisional it took, and its
/// PRACK's own client transaction re-sends the PRACK (§4).
pub fn prack_missing(facts: &LossFacts, provisional: &Ident, rseq: u64) -> Explanation {
    let prack_lost = facts.lost(&provisional.dst, &provisional.src, |d| {
        d.ident.is_request("PRACK")
            && d.ident.call_id == provisional.call_id
            && d.marks.rack == Some((rseq, provisional.cseq))
    });
    Explanation::told(prack_lost || facts.copies_of(&provisional.with_rseq(rseq)).all_lost())
}
