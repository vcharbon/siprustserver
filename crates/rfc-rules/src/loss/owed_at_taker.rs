//! A message owed at a taker and missing from its record: the owed message
//! lost on its way, or the message that owed it never taken.

use super::facts::{Ident, LossFacts};
use super::Explanation;

/// **RFC 3261 §13.2.2.4: the UAC ACKs every 2xx that confirms a dialog.** The
/// UAS's record holds `final_`, the dialog-creating 2xx it sent, and no ACK to
/// it. Explained where an ACK to that INVITE CSeq on that dialog was lost
/// toward the UAS, or every copy of the 2xx was lost toward the UAC (§13.3.1.4:
/// it took none, so it owed none).
pub fn ack_missing(facts: &LossFacts, final_: &Ident) -> Explanation {
    let ack_lost = facts.lost(&final_.dst, &final_.src, |d| {
        d.ident.is_request("ACK")
            && d.ident.call_id == final_.call_id
            && d.ident.cseq == final_.cseq
            && d.ident.to_tag == final_.to_tag
    });
    Explanation::told(ack_lost || facts.copies_of(final_).all_lost())
}

/// **RFC 3262 §4, §7.2: the UAC PRACKs every reliable provisional, its RAck
/// naming the provisional's RSeq and its INVITE's CSeq.** The UAS's record
/// holds `provisional`, the reliable provisional of RSeq `rseq` it sent, and no
/// PRACK to it. Explained where a PRACK whose RAck names it was lost toward the
/// UAS, or every copy of the provisional was lost toward the UAC: it took none,
/// so it owed none.
pub fn prack_missing(facts: &LossFacts, provisional: &Ident, rseq: u64) -> Explanation {
    let prack_lost = facts.lost(&provisional.dst, &provisional.src, |d| {
        d.ident.is_request("PRACK")
            && d.ident.call_id == provisional.call_id
            && d.marks.rack == Some((rseq, provisional.cseq))
    });
    Explanation::told(prack_lost || facts.copies_of(provisional).all_lost())
}
