//! RFC 3261 §21.4.27 — a 491 names a request of the UAS's own pending on the
//! dialog; RFC 3311 §5.2 adds the UAS's unanswered offer, which only an UPDATE
//! carrying one can cross.

use std::collections::{BTreeMap, BTreeSet};

use crate::verdict::{Decision, Evidence, Finding, PendinglessRefusal, RuleId};
use crate::wire::{Kind, Msg, WireView};

use super::super::correlation::Parties;
use super::super::Obligation;

/// **A 491 to a bodyless UPDATE needs a request of the UAS's own pending.**
/// An UPDATE carrying no body carries no offer, so it crosses no offer of the
/// UAS's (RFC 3311 §5.2); 491 Request Pending then says only what §21.4.27
/// says, that the UAS has a request of its own pending within the dialog. With
/// none, the UPDATE is a target refresh owed its answer.
///
/// Charges the UAS, on each 491 it sends to a bodyless UPDATE it took. A
/// request it sent within the dialog (To tag present; ACK and CANCEL aside)
/// and had taken no final to, when the UPDATE arrived or when the 491 left,
/// discharges it: the dialog-creating INVITE is not within the dialog. An
/// UPDATE whose body the vantage did not carry decides nothing, nor does a
/// 491 the UAS took to an UPDATE on another call before and passes on: a
/// relay's refusal states its peer's pending request, not its own.
pub struct Update491WithoutABody;

/// One user agent's view of a dialog, tags unordered.
type DialogKey<'a> = (&'a str, &'a str, &'a str, &'a str);

/// A request in flight: its CSeq number and method.
type Pending<'a> = (u32, &'a str);

/// The UPDATEs taken, by dialog and CSeq: the UPDATE's view index, whether it
/// carried no body (`None` where the vantage carried no body bytes), and
/// whether a request was pending at it.
type Taken<'a> = BTreeMap<(DialogKey<'a>, u32), (usize, Option<bool>, bool)>;

impl Obligation for Update491WithoutABody {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let parties = Parties::of(wire.msgs);
        let mut pending: BTreeMap<DialogKey<'_>, BTreeSet<Pending<'_>>> = BTreeMap::new();
        let mut taken = Taken::new();
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            if msg.repeat {
                continue;
            }
            match &msg.kind {
                Kind::Request { method } => {
                    if let Some(key) = dialog_key(&parties, msg, parties.sent_by(msg)) {
                        let own = !["ACK", "CANCEL"].iter().any(|m| method.eq_ignore_ascii_case(m));
                        if own {
                            pending.entry(key).or_default().insert((msg.cseq, &msg.cseq_method));
                        }
                    }
                    if !method.eq_ignore_ascii_case("UPDATE") {
                        continue;
                    }
                    let Some(key) = dialog_key(&parties, msg, parties.took(msg)) else { continue };
                    let bodyless = msg.body.as_ref().map(Vec::is_empty);
                    let was_pending = pending.get(&key).is_some_and(|p| !p.is_empty());
                    taken.entry((key, msg.cseq)).or_insert((mi, bodyless, was_pending));
                }
                Kind::Response { status } => {
                    let Some(key) = dialog_key(&parties, msg, parties.took(msg)) else { continue };
                    if *status >= 200 {
                        if let Some(p) = pending.get_mut(&key) {
                            p.remove(&(msg.cseq, msg.cseq_method.as_str()));
                        }
                    }
                    if *status < 200 || !msg.cseq_method.eq_ignore_ascii_case("UPDATE") {
                        continue;
                    }
                    let Some(uas) = dialog_key(&parties, msg, parties.sent_by(msg)) else {
                        continue;
                    };
                    let Some((update, bodyless, was_pending)) = taken.remove(&(uas, msg.cseq))
                    else {
                        continue;
                    };
                    if *status != 491 || bodyless == Some(false) {
                        continue;
                    }
                    let still_pending = pending.get(&uas).is_some_and(|p| !p.is_empty());
                    let decision = match bodyless {
                        None => Decision::Undecidable("the vantage carried no body for the UPDATE"),
                        Some(_) if was_pending || still_pending => Decision::Compliant,
                        Some(_) if parties.passes_on_response(wire.msgs, mi) => {
                            Decision::Undecidable("the UAS passed on a 491 it took on another call")
                        }
                        Some(_) => {
                            Decision::Violated(Evidence::PendinglessRefusal(PendinglessRefusal {
                                pendingless_491_msg: mi,
                                pendingless_491_hop: msg.hop,
                                pendingless_491_ts_us: msg.at_us,
                                bodyless_update_msg: update,
                            }))
                        }
                    };
                    out.push(Finding {
                        rule: RuleId::Update491WithoutABody,
                        emitter: msg.src.clone(),
                        taker: msg.dst.clone(),
                        cseq: msg.cseq,
                        relayed: false,
                        anchor: mi,
                        decision,
                    });
                }
            }
        }
        out
    }
}

/// The dialog `msg` rides as the user agent of `ep` sees it, tags unordered;
/// `None` where either tag is missing: no dialog yet.
fn dialog_key<'m>(parties: &Parties<'m>, msg: &'m Msg, ep: &'m str) -> Option<DialogKey<'m>> {
    let (Some(from), Some(to)) = super::tags(msg) else { return None };
    let (lo, hi) = if from <= to { (from, to) } else { (to, from) };
    Some((parties.agent(&msg.call_id, ep), msg.call_id.as_str(), lo, hi))
}
