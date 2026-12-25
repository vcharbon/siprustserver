//! RFC 3261 §13.3.1.4 — the UAS re-sends its 2xx to an INVITE until the ACK.

use std::collections::BTreeMap;

use crate::verdict::{Decision, Evidence, Finding, RuleId, TwoXxRungMissed};
use crate::wire::{Kind, Msg, WireView};

use super::super::{Obligation, SAME_INSTANT_US, T1_64_US, T1_US};

/// T2 (RFC 3261 §17, Table 4), microseconds: the ceiling on a 2xx's
/// retransmission interval.
const T2_US: u64 = 4_000_000;

/// **RFC 3261 §13.3.1.4, §17.2.1; RFC 6026 §8 — a UAS re-sends its 2xx to an
/// INVITE until the ACK comes.** The 2xx "is passed to the transport with an
/// interval that starts at T1 seconds and doubles for each retransmission
/// until it reaches T2 seconds", "even if the transport at the UAS is
/// reliable", and stops when the ACK arrives or 64·T1 after the first send.
///
/// The occasion is one 2xx to an INVITE, initial or re-INVITE, the endpoint
/// sent: its Call-ID, CSeq and To tag. Its ladder ends at the first of an ACK
/// for it reaching the endpoint, a BYE on its dialog sent or taken, and 64·T1
/// after the first copy. Until then each copy leaves within min(T1·2^k, T2)
/// of the copy before, plus one tick of the harness clock; an ACK or BYE that
/// comes by then ends the ladder in time. Extra copies are no fault.
///
/// Charges the endpoint that sent the 2xx. Undecidable: a 2xx the endpoint
/// took on the same Call-ID before it sent it (a hop passing a 2xx on is not
/// its UAS), and an observation that stops before the missed copy was due.
pub struct Uas2xxRetransmittedUntilAck;

impl Obligation for Uas2xxRetransmittedUntilAck {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let mut ladders: BTreeMap<Key<'_>, Ladder> = BTreeMap::new();
        let mut senders: BTreeMap<TwoXx<'_>, Vec<(&str, usize)>> = BTreeMap::new();
        let mut ends: Vec<End<'_>> = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            if let Some(two_xx) = TwoXx::of(msg) {
                senders.entry(two_xx).or_default().push((msg.src.as_str(), mi));
                let key = Key { uas: msg.src.as_str(), two_xx };
                ladders
                    .entry(key)
                    .or_insert_with(|| Ladder::opened_by(mi, msg))
                    .copies
                    .push(msg.at_us);
            } else if let Some(end) = End::of(mi, msg) {
                ends.push(end);
            }
        }
        let mut out: Vec<Finding> = ladders
            .iter()
            .map(|(key, ladder)| {
                let passed_on = senders[&key.two_xx]
                    .iter()
                    .any(|(src, mi)| *src != key.uas && *mi < ladder.first_msg);
                let decision = if passed_on {
                    Decision::Undecidable("the endpoint passed the 2xx on (a hop is not its UAS)")
                } else {
                    ladder.decide(key, &ends, wire)
                };
                Finding {
                    rule: RuleId::Uas2xxRetransmittedUntilAck,
                    emitter: key.uas.to_string(),
                    taker: ladder.taker.clone(),
                    cseq: key.two_xx.cseq,
                    relayed: false,
                    anchor: ladder.first_msg,
                    decision,
                }
            })
            .collect();
        out.sort_by_key(|f| f.anchor);
        out
    }
}

/// One 2xx to an INVITE as every copy of it names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TwoXx<'a> {
    call: &'a str,
    cseq: u32,
    to_tag: &'a str,
}

impl<'a> TwoXx<'a> {
    /// The 2xx `msg` is a copy of, where it is a 2xx to an INVITE with a To tag.
    fn of(msg: &'a Msg) -> Option<Self> {
        let Kind::Response { status } = msg.kind else { return None };
        if !(200..300).contains(&status) || !msg.cseq_method.eq_ignore_ascii_case("INVITE") {
            return None;
        }
        let to_tag = msg.to_tag.as_deref().filter(|t| !t.is_empty())?;
        Some(TwoXx { call: msg.call_id.as_str(), cseq: msg.cseq, to_tag })
    }
}

/// A ladder's owner: the endpoint that sent the 2xx, and the 2xx.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key<'a> {
    uas: &'a str,
    two_xx: TwoXx<'a>,
}

/// What ends a ladder: an ACK naming the 2xx, or a BYE on its dialog.
struct End<'a> {
    msg: usize,
    at_us: u64,
    src: &'a str,
    call: &'a str,
    ack_cseq: Option<u32>,
    tags: [Option<&'a str>; 2],
}

impl<'a> End<'a> {
    fn of(msg: usize, m: &'a Msg) -> Option<Self> {
        let ack = m.is_request("ACK");
        if !ack && !m.is_request("BYE") {
            return None;
        }
        Some(End {
            msg,
            at_us: m.at_us,
            src: m.src.as_str(),
            call: m.call_id.as_str(),
            ack_cseq: ack.then_some(m.cseq),
            tags: [m.from_tag.as_deref(), m.to_tag.as_deref()],
        })
    }

    /// Whether this ends the ladder of `key`'s 2xx: an ACK the UAS took
    /// naming it, or a BYE either side sent on its dialog.
    fn ends(&self, key: &Key<'_>) -> bool {
        let TwoXx { call, cseq, to_tag } = key.two_xx;
        if self.call != call {
            return false;
        }
        match self.ack_cseq {
            Some(ack_cseq) => {
                self.src != key.uas && ack_cseq == cseq && self.tags[1] == Some(to_tag)
            }
            None => self.tags.contains(&Some(to_tag)),
        }
    }
}

/// The copies of one 2xx the endpoint sent, in send order.
struct Ladder {
    first_msg: usize,
    hop: usize,
    status: u16,
    taker: String,
    copies: Vec<u64>,
}

impl Ladder {
    fn opened_by(mi: usize, msg: &Msg) -> Self {
        Ladder {
            first_msg: mi,
            hop: msg.hop,
            status: msg.status().unwrap_or_default(),
            taker: msg.dst.clone(),
            copies: Vec::new(),
        }
    }

    /// Walk the copies against the §13.3.1.4 intervals until the ladder ends.
    fn decide(&self, key: &Key<'_>, ends: &[End<'_>], wire: &WireView<'_>) -> Decision {
        let first_us = self.copies[0];
        let give_up_us = first_us + T1_64_US;
        let ended_us =
            ends.iter().filter(|e| e.msg > self.first_msg && e.ends(key)).map(|e| e.at_us).min();
        let (mut prev_us, mut later) = (first_us, self.copies[1..].iter().copied());
        let mut on_time = 1u32;
        loop {
            let interval_us = (T1_US << (on_time - 1).min(3)).min(T2_US);
            let due_us = prev_us + interval_us;
            if due_us >= give_up_us {
                return Decision::Compliant;
            }
            let by_us = due_us + SAME_INSTANT_US;
            if ended_us.is_some_and(|at| at <= by_us) {
                return Decision::Compliant;
            }
            let next = later.next();
            if let Some(at) = next.filter(|at| *at <= by_us) {
                prev_us = at;
                on_time += 1;
                continue;
            }
            if wire.obs.last_us < by_us {
                return Decision::Undecidable(
                    "the observation stopped before the next copy was due — truncation, not absence",
                );
            }
            return Decision::Violated(Evidence::TwoXxRungMissed(TwoXxRungMissed {
                unrepeated_2xx_msg: self.first_msg,
                unrepeated_2xx_hop: self.hop,
                unrepeated_2xx_ts_us: first_us,
                status: self.status,
                to_tag: key.two_xx.to_tag.to_string(),
                copies_on_time: on_time,
                last_copy_ts_us: prev_us,
                interval_us,
                late_copy_ts_us: next,
                ended_ts_us: ended_us,
            }));
        }
    }
}

#[cfg(test)]
mod tests;
