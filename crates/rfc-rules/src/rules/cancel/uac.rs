//! The INVITE transactions each endpoint drove as UAC, read off one view: the
//! INVITEs, finals, ACKs and CANCELs of each, and the UAC's own ACK of the
//! final that completed it. Shared by `no-cancel-after-final` and
//! `request-copy-after-final`, which both judge an act by whether the emitter
//! had ACKed the final first.

use std::collections::BTreeMap;
use std::rc::Rc;

use crate::wire::{Kind, Msg, WireView};

use super::super::sent_by::SentBys;
use super::super::sides::Sides;
use super::keys::UacKey;

/// What one endpoint did on one branch as UAC, in view order: the INVITEs it
/// sent, the finals it took, and the ACKs and CANCELs it sent there.
#[derive(Debug, Default)]
pub(crate) struct UacTxn<'a> {
    pub(crate) invites: Vec<Emitted<'a>>,
    pub(crate) finals: Vec<Final<'a>>,
    pub(crate) acks: Vec<Emitted<'a>>,
    pub(crate) cancels: Vec<Emitted<'a>>,
}

/// One request an endpoint sent on the transaction, and where it went.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Emitted<'a> {
    pub(crate) msg: usize,
    pub(crate) hop: usize,
    pub(crate) ts_us: u64,
    pub(crate) taker: &'a str,
}

/// A final an endpoint took for its own INVITE.
#[derive(Debug)]
pub(crate) struct Final<'a> {
    pub(crate) msg: usize,
    pub(crate) hop: usize,
    pub(crate) ts_us: u64,
    pub(crate) status: u16,
    /// The CSeq number and To tag a 2xx's ACK carries (§13.2.2.4).
    pub(crate) cseq: u32,
    pub(crate) to_tag: &'a str,
}

/// What one view's messages say about the transactions each endpoint drove as
/// UAC. Repeats are skipped: retransmitting until answered is required
/// behaviour, never a second act. A request's act is read off its request
/// line, never its CSeq method, which a CANCEL may mis-spell
/// (`cancel-cseq-method`).
#[derive(Debug, Default)]
pub(crate) struct UacReading<'a> {
    pub(crate) txns: BTreeMap<UacKey<'a>, UacTxn<'a>>,
    /// (emitter, call, CSeq number, To tag) → every ACK the emitter sent in that
    /// dialog, with its branch, in view order: a 2xx's ACK rides a branch of
    /// its own, so the dialog is what ties it to the final.
    acks_2xx: BTreeMap<AckDialog<'a>, Vec<SentAck<'a>>>,
    sent_bys: Rc<SentBys<'a>>,
}

/// The dialog a 2xx's ACK names (§13.2.2.4): its sender, the call, the
/// INVITE's CSeq number and the 2xx's To tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct AckDialog<'a> {
    emitter: &'a str,
    call_id: &'a str,
    cseq: u32,
    to_tag: &'a str,
}

/// An ACK an endpoint sent, and the transaction its top Via names.
#[derive(Debug)]
struct SentAck<'a> {
    ack: Emitted<'a>,
    on: UacKey<'a>,
}

impl<'a> UacReading<'a> {
    pub(crate) fn of(wire: &WireView<'a>) -> Self {
        let msgs = wire.msgs;
        let sides = wire.sides();
        let mut seen = UacReading { sent_bys: wire.sent_bys().clone(), ..UacReading::default() };
        for (mi, msg) in msgs.iter().enumerate() {
            seen.absorb(&sides, mi, msg);
        }
        seen
    }

    /// The transaction the request `msg`, going out on `branch`, belongs to.
    pub(crate) fn key_of(&self, msg: &'a Msg, branch: &'a str) -> UacKey<'a> {
        UacKey::sent_by(&self.sent_bys, msg, branch)
    }

    /// The first final the emitter of `key` took after message `from`, and
    /// the ACK it sent for that final, both before message `before`; `None`
    /// wherever either is missing. A non-2xx final's ACK rides the INVITE's
    /// branch (§17.1.1.3). A 2xx's ACK is its own transaction in the dialog
    /// the 2xx made (§13.2.2.4): the 2xx's CSeq number and To tag, on a branch
    /// the emitter sent no INVITE on — an ACK on an INVITE's branch
    /// acknowledges that INVITE's non-2xx.
    pub(crate) fn acked_final(
        &self,
        key: &UacKey<'a>,
        from: usize,
        before: usize,
    ) -> Option<(&Final<'a>, &Emitted<'a>)> {
        let txn = self.txns.get(key)?;
        let fin = txn.finals.iter().find(|f| f.msg > from && f.msg < before)?;
        let in_window = |a: &&Emitted<'_>| a.msg > fin.msg && a.msg < before;
        let ack = if (200..300).contains(&fin.status) {
            let dialog = AckDialog {
                emitter: key.emitter,
                call_id: key.call_id,
                cseq: fin.cseq,
                to_tag: fin.to_tag,
            };
            self.acks_2xx
                .get(&dialog)?
                .iter()
                .filter(|sent| !self.sent_invite_on(&sent.on))
                .map(|sent| &sent.ack)
                .find(in_window)?
        } else {
            txn.acks.iter().find(in_window)?
        };
        Some((fin, ack))
    }

    fn sent_invite_on(&self, key: &UacKey<'a>) -> bool {
        self.txns.get(key).is_some_and(|txn| !txn.invites.is_empty())
    }

    fn absorb(&mut self, sides: &Sides<'a>, mi: usize, msg: &'a Msg) {
        if msg.repeat {
            return;
        }
        let Some(branch) = msg.via_branch.as_deref().filter(|b| !b.is_empty()) else { return };
        if let Some(status) = msg.status() {
            if status < 200 || !msg.cseq_method.eq_ignore_ascii_case("INVITE") {
                return;
            }
            let on = UacKey::taken_by(sides, &self.sent_bys, msg, branch);
            self.txns.entry(on).or_default().finals.push(Final {
                msg: mi,
                hop: msg.hop,
                ts_us: msg.at_us,
                status,
                cseq: msg.cseq,
                to_tag: msg.to_tag.as_deref().unwrap_or_default(),
            });
            return;
        }
        let Kind::Request { method } = &msg.kind else { return };
        let emitted = Emitted { msg: mi, hop: msg.hop, ts_us: msg.at_us, taker: msg.dst.as_str() };
        let method = method.to_ascii_uppercase();
        let on = self.key_of(msg, branch);
        if method == "ACK" {
            let dialog = AckDialog {
                emitter: msg.src.as_str(),
                call_id: msg.call_id.as_str(),
                cseq: msg.cseq,
                to_tag: msg.to_tag.as_deref().unwrap_or_default(),
            };
            self.acks_2xx.entry(dialog).or_default().push(SentAck { ack: emitted, on: on.clone() });
        }
        let txn = self.txns.entry(on).or_default();
        match method.as_str() {
            "INVITE" => txn.invites.push(emitted),
            "ACK" => txn.acks.push(emitted),
            "CANCEL" => txn.cancels.push(emitted),
            _ => {}
        }
    }
}
