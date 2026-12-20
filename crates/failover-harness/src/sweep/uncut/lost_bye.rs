//! R1's exception 8: a request crossing a BYE may be answered 481 by either
//! side; when the BYE was lost with the primary, the request may also be
//! carried out before the call ends, and the BYE's retransmission may then
//! draw 481.
//!
//! On a call that changed serving node, the request's own sender may be
//! answered 481 in place of the uncut final, once per call whose dialog a
//! BYE sent to it ended within 64·T1 of that answer. The rest is folded only
//! where the survivor may also lack the call's end (`end_lost`: the
//! primary's last write, the BYE's turn or a later one, never applied at the
//! backup, or a BYE reaching it dead):
//! - one crossing request per BYE, relayed to the BYE's sender, who answers
//!   it 481 (RFC 5407 §3.2.2), with the hop ACK of an INVITE's;
//! - its own sender answered 2xx in place of the uncut failure, the request
//!   carried out, under the same bound as the 481;
//! - a REFER carried out: its NOTIFYs to the REFER's sender before that
//!   dialog's BYE, the later requests of that stream numbered past them, and
//!   the transfer target's leg, ended by a BYE;
//! - the survivor's BYE to the BYE's sender, once, right after a request
//!   inside the dialog it was sent (the crossing one, which it refused),
//!   and after that BYE, the 481 on the sender's BYE in place of its 2xx;
//! - the CDR ending on a peer's final rather than its BYE where the survivor
//!   ended a BYE sender's dialog, a transfer's legs ended among its b-legs.

use std::collections::{HashMap, HashSet};

use call::{LegState, TerminationCause};

use super::observed::Disposition;
use super::transcript::{Token, Transcript};

/// What exception 8 lets one party see.
pub(super) struct PartyFold<'a> {
    /// The calls whose dialog a BYE sent to the party ended, and when that
    /// BYE was first delivered: a request answered within [`CROSSING`] of it
    /// crossed it.
    crossed: HashMap<&'a str, u64>,
    /// The calls on which the party sent a BYE lost with the primary.
    byes_sent: HashSet<&'a str>,
    /// The calls whose REFER from the party was carried out.
    refers: HashSet<&'a str>,
    /// The relayed request of each call, method and CSeq, and whether its
    /// hop ACK came.
    relayed: HashMap<&'a str, (&'a str, u32, bool)>,
    /// Where the survivor's BYE ended each call's dialog with the BYE's
    /// sender.
    ended: HashMap<&'a str, usize>,
    /// The NOTIFYs admitted in each request stream.
    notified: HashMap<usize, u32>,
    /// The survivor may lack the call's end and the call changed serving
    /// node.
    lost: bool,
    /// The calls whose crossing request was answered 481, or 2xx where it
    /// was carried out, in place of the uncut final.
    answered: HashSet<&'a str>,
    /// What the fold admitted, for the cell's judgement.
    pub(super) used: Used,
}

/// What exception 8 admitted in a party's transcript beyond the 481s.
#[derive(Clone, Copy, Default)]
pub(super) struct Used {
    /// The survivor ended a BYE sender's dialog.
    pub(super) bye_sender_ended: bool,
    /// A REFER crossing the BYE was carried out.
    pub(super) transfer: bool,
}

impl<'a> PartyFold<'a> {
    /// The fold of `cut` against `uncut`, on a call that `moved` serving
    /// node and whose survivor may lack its end when `end_lost`.
    pub(super) fn new(
        uncut: &Transcript,
        cut: &'a Transcript,
        moved: bool,
        end_lost: bool,
    ) -> Self {
        let lost = moved && end_lost;
        PartyFold {
            crossed: if moved { byes_delivered(&cut.requests) } else { HashMap::new() },
            byes_sent: if lost { byes_sent(&cut.responses) } else { HashSet::new() },
            refers: if lost { refers_carried_out(uncut, cut) } else { HashSet::new() },
            relayed: HashMap::new(),
            ended: HashMap::new(),
            notified: HashMap::new(),
            lost,
            answered: HashSet::new(),
            used: Used::default(),
        }
    }

    /// The text the request `c` compares by: its CSeq numbered as if the
    /// admitted NOTIFYs of its stream had not been sent.
    pub(super) fn text(&self, c: &Token) -> String {
        match self.notified.get(&c.stream) {
            Some(n) => Token { cseq: c.cseq.saturating_sub(*n), ..c.clone() }.text(),
            None => c.text(),
        }
    }

    /// Whether the request `c`, following `earlier`, is one the fold admits:
    /// the request relayed to the BYE's sender and the hop ACK of a relayed
    /// INVITE, the survivor's BYE to that sender, each once per call, or a
    /// NOTIFY of a carried-out REFER before its dialog's BYE.
    pub(super) fn admits(&mut self, c: &'a Token, earlier: &[Token]) -> bool {
        let call = c.call.as_str();
        if self.refers.contains(call) && c.is_request("NOTIFY") {
            let ended = earlier.iter().any(|e| e.call == c.call && e.is_request("BYE"));
            if !ended {
                *self.notified.entry(c.stream).or_default() += 1;
            }
            return !ended;
        }
        if !self.byes_sent.contains(call) {
            return false;
        }
        if c.is_request("ACK") {
            return match self.relayed.get_mut(call) {
                Some((method, cseq, acked))
                    if *method == "INVITE" && *cseq == c.cseq && !*acked =>
                {
                    *acked = true;
                    true
                }
                _ => false,
            };
        }
        if c.is_request("BYE") {
            if self.ended.contains_key(call) || !after_a_crossing_request(c, earlier) {
                return false;
            }
            self.ended.insert(call, c.at);
            self.used.bye_sender_ended = true;
            return true;
        }
        if !c.is_request("CANCEL") && !self.relayed.contains_key(call) {
            self.relayed.insert(call, (c.method.as_str(), c.cseq, false));
            return true;
        }
        false
    }

    /// Whether `c` stands for the uncut final `u` of the same transaction:
    /// the request crossing a BYE, on a call whose dialog that BYE ended,
    /// answered 481 or, where the BYE was lost with the primary and the
    /// request carried out, 2xx, once per call; the 481 on the BYE's
    /// sender's BYE once the survivor's BYE ended its dialog.
    pub(super) fn answers(&mut self, u: &Token, c: &'a Token) -> bool {
        let (Some(was), Some(is)) = (u.status(), c.status()) else {
            return false;
        };
        if was < 200 || u.transaction() != c.transaction() {
            return false;
        }
        let call = c.call.as_str();
        if u.method == "BYE" {
            return (200..300).contains(&was)
                && is == 481
                && self.ended.get(call).is_some_and(|at| *at < c.at);
        }
        let refused = is == 481 && was != 481;
        let carried = self.lost && (200..300).contains(&is) && was >= 300;
        let crossing = self.crossed.get(call).is_some_and(|bye| c.ms.abs_diff(*bye) <= CROSSING);
        if (refused || carried) && crossing && self.answered.insert(call) {
            self.used.transfer |= carried && u.method == "REFER";
            return true;
        }
        false
    }
}

/// Whether the request the party was sent on `bye`'s call just before it,
/// ACKs aside, is one inside the dialog other than a BYE: the crossing
/// request the BYE's sender refused, which made the survivor end its dialog.
fn after_a_crossing_request(bye: &Token, earlier: &[Token]) -> bool {
    earlier
        .iter()
        .rev()
        .find(|e| e.call == bye.call && !e.is_request("ACK"))
        .is_some_and(|e| !e.to.is_empty() && !e.is_request("BYE"))
}

/// The longest a non-INVITE transaction lives (64·T1, RFC 3261 §17.1.2.2):
/// a request that crossed a BYE was answered within it of that BYE's
/// delivery, both transactions in flight at once.
const CROSSING: u64 = 32_000;

/// The calls whose dialog a BYE sent to the party ended.
fn ended_calls(requests: &[Token]) -> HashSet<&str> {
    byes_delivered(requests).into_keys().collect()
}

/// When the first BYE sent to the party on each call was delivered.
fn byes_delivered(requests: &[Token]) -> HashMap<&str, u64> {
    let mut delivered = HashMap::new();
    for r in requests.iter().filter(|r| r.is_request("BYE")) {
        delivered.entry(r.call.as_str()).or_insert(r.ms);
    }
    delivered
}

/// The calls on which the party sent a BYE: it was sent the BYE's final.
fn byes_sent(responses: &[Token]) -> HashSet<&str> {
    responses
        .iter()
        .filter(|r| r.method == "BYE" && r.status().is_some_and(|s| s >= 200))
        .map(|r| r.call.as_str())
        .collect()
}

/// The calls whose REFER from the party the cut run answered 2xx where the
/// uncut run answered it a failure, and whose dialog a BYE sent to the party
/// then ended.
fn refers_carried_out<'a>(uncut: &Transcript, cut: &'a Transcript) -> HashSet<&'a str> {
    let ended = ended_calls(&cut.requests);
    let failed = |c: &Token| {
        uncut
            .responses
            .iter()
            .any(|u| u.transaction() == c.transaction() && u.status().is_some_and(|s| s >= 300))
    };
    cut.responses
        .iter()
        .filter(|c| c.method == "REFER" && c.status().is_some_and(|s| (200..300).contains(&s)))
        .filter(|c| ended.contains(c.call.as_str()) && failed(c))
        .map(|c| c.call.as_str())
        .collect()
}

/// Whether `t`, a party the uncut run never reached, is a transfer target's
/// leg: dialled, then each of its calls ended by a BYE sent to it.
pub(super) fn transfer_leg(t: &Transcript) -> bool {
    let first = t.requests.first().is_some_and(|r| r.is_request("INVITE") && r.to.is_empty());
    let calls: HashSet<&str> = t.requests.iter().map(|r| r.call.as_str()).collect();
    let ended = calls.iter().all(|call| {
        t.requests.iter().rev().find(|r| r.call == *call).is_some_and(|r| r.is_request("BYE"))
    });
    first && ended && t.responses.is_empty()
}

/// Whether the cut CDR `cut` stands for the uncut one `uncut` under what
/// the fold `used`: the call ended on a peer's final in place of its BYE
/// where the survivor ended a BYE sender's dialog, the uncut b-legs kept in
/// order, and a carried-out transfer's legs after them, each terminated.
pub(super) fn cdr_admits(uncut: &Disposition, cut: &Disposition, used: Used) -> bool {
    let ended = cut.ended == uncut.ended
        || (used.bye_sender_ended
            && uncut.ended == Some(TerminationCause::RemoteBye)
            && cut.ended == Some(TerminationCause::RemoteFinal));
    let kept = cut.b_legs.starts_with(&uncut.b_legs);
    let extra = &cut.b_legs[uncut.b_legs.len().min(cut.b_legs.len())..];
    let legs = extra.is_empty()
        || (used.transfer && extra.iter().all(|(s, _)| *s == LegState::Terminated));
    ended && cut.a_leg == uncut.a_leg && kept && legs
}
