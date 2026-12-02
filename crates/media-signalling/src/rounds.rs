//! One session's offers and their outcomes, as the media rules read them
//! off its SIP (RFC 3261 §13.2.1, §14; RFC 3262 §5; RFC 3311 §5; RFC 3264
//! §4): a request's description is an offer, answered by a 2xx or a
//! reliable provisional to it, refused by a failure final; a 2xx or a
//! reliable provisional that answers no offer makes one, answered by the
//! ACK or the PRACK. An unreliable provisional's description answers the
//! session's opening offer at once, so early media is in force from it.
//! Each dialog of a forked INVITE is an exchange of its own (§13.2.1): one
//! branch's failure refuses the offer for that branch alone.
//!
//! Before the INVITE's 2xx, a provisional's `P-Early-Media` (RFC 5009)
//! narrows its dialog's answer, and a later provisional with none keeps it
//! (§8); the 2xx ends it. A 2xx that repeats no description puts its own
//! dialog's last answer in force again, in its description's own direction.

use std::collections::{BTreeMap, BTreeSet};

use rtp_rules::{Description, Exchange, Outcome, Session};
use sip_message::sdp_doc::SdpDirection;
use sip_message::sniff;

use crate::described::{early_media, narrowed_by};
use crate::Message;

/// An offer's answer in one dialog: the offer's index and the dialog's To
/// tag.
type Answering = (usize, String);

/// A request by its sender's From tag, CSeq number and method.
type Transaction = (String, u32, String);

/// An INVITE's dialog: its sender's From tag, its CSeq number, and the To
/// tag of the dialog a response to it made.
type InviteDialog = (String, u32, String);

/// One session and the offers that wait for their outcome.
#[derive(Debug, Default)]
pub(crate) struct Rounds {
    pub(crate) session: Session,
    /// The offer each request carried, by its transaction.
    offered: BTreeMap<Transaction, usize>,
    /// The To tag of the dialog whose failure final refused an offer, by
    /// the offer's index: another dialog's answer still answers it.
    refused_by: BTreeMap<usize, String>,
    /// The offer a 2xx or a reliable provisional made, by the INVITE
    /// dialog it answers in: the ACK or the PRACK answers it.
    made: BTreeMap<InviteDialog, usize>,
    /// The INVITE dialogs whose made offer was answered: a description in
    /// a later response to that INVITE in that dialog offers nothing (RFC
    /// 3261 §13.3.1.4).
    completed: BTreeSet<InviteDialog>,
    /// The offers an initial INVITE carried: an unreliable provisional's
    /// description answers one.
    opening: BTreeSet<usize>,
    /// Each dialog's last answer to an offer, in its description's own
    /// direction.
    own: BTreeMap<Answering, Description>,
    /// The early media each dialog's provisionals state, until the 2xx.
    early: BTreeMap<Answering, SdpDirection>,
    /// The exchange each offer's latest answer is in.
    latest: BTreeMap<usize, usize>,
}

impl Rounds {
    /// `message`, carrying `description` when it carries one.
    pub(crate) fn feed(&mut self, message: &Message<'_>, description: Option<Description>) {
        let raw = message.raw;
        let Some(cseq) = sniff::cseq_number(raw) else { return };
        let Some(method) = sniff::cseq_method_token(raw) else { return };
        let from_tag = sniff::from_tag(raw);
        let to_tag = sniff::to_tag(raw);
        let transaction = (from_tag, cseq, method);
        match sniff::resp_status(raw) {
            None => {
                let initial = transaction.2 == "INVITE" && to_tag.is_empty();
                let rack = sniff::rack_cseq(raw);
                self.request(transaction, &to_tag, initial, rack, description)
            }
            Some(status) => self.response(message, transaction, &to_tag, status, description),
        }
    }

    /// A request's `description`: the answer an ACK or a PRACK (its `rack`
    /// naming the INVITE's CSeq) gives an offer a response made in the
    /// dialog `to_tag` names, else an offer, `initial` when an initial
    /// INVITE carries it.
    fn request(
        &mut self,
        transaction: Transaction,
        to_tag: &str,
        initial: bool,
        rack: Option<u32>,
        description: Option<Description>,
    ) {
        let Some(description) = description else { return };
        let (tag, cseq, method) = &transaction;
        let answers = match method.as_str() {
            "ACK" => Some(*cseq),
            "PRACK" => rack,
            _ => None,
        };
        if let Some(invite) = answers {
            let dialog = (tag.clone(), invite, to_tag.to_string());
            if let Some(index) = self.made.remove(&dialog) {
                self.completed.insert(dialog);
                self.answer(index, description);
                return;
            }
        }
        if method == "ACK" || self.offered.contains_key(&transaction) {
            return;
        }
        let index = self.session.exchanges.len();
        if initial {
            self.opening.insert(index);
        }
        self.offered.insert(transaction, index);
        self.session.exchanges.push(Exchange { offer: description, outcome: Outcome::Pending });
    }

    /// A response of `status` to `transaction`, in the dialog `to_tag`
    /// names, carrying `description` when it carries one.
    fn response(
        &mut self,
        message: &Message<'_>,
        transaction: Transaction,
        to_tag: &str,
        status: u16,
        description: Option<Description>,
    ) {
        let offered = self.offered.get(&transaction).copied();
        let reliable = sniff::identity(message.raw).reliable;
        let binding = (200..300).contains(&status) || ((101..200).contains(&status) && reliable);
        match (offered, description) {
            (Some(index), _) if status >= 300 => {
                let at = message.at;
                if let Some(e) = self.session.exchanges.get_mut(index) {
                    if e.outcome == Outcome::Pending {
                        e.outcome = Outcome::Refused(at);
                        self.refused_by.insert(index, to_tag.to_string());
                    }
                }
            }
            (Some(index), Some(answer))
                if binding || (status > 100 && self.opening.contains(&index)) =>
            {
                let answering = (index, to_tag.to_string());
                self.own.insert(answering.clone(), answer.clone());
                let answer = if status < 200 {
                    if let Some(stated) = early_media(message.raw) {
                        self.early.insert(answering.clone(), stated);
                    }
                    match self.early.get(&answering) {
                        Some(by) => narrowed_by(answer, *by),
                        None => answer,
                    }
                } else {
                    self.early.remove(&answering);
                    answer
                };
                self.answer(index, answer);
            }
            (Some(index), None) if (200..300).contains(&status) && transaction.2 == "INVITE" => {
                let answering = (index, to_tag.to_string());
                self.early.remove(&answering);
                if let Some(own) = self.own.get(&answering) {
                    let at = message.at;
                    let again = Description {
                        sent_ms: at.sent_ms,
                        delivered_ms: at.delivered_ms,
                        ..own.clone()
                    };
                    self.answer(index, again);
                }
            }
            (None, Some(offer)) if binding && transaction.2 == "INVITE" => {
                let dialog = (transaction.0, transaction.1, to_tag.to_string());
                if !self.made.contains_key(&dialog) && !self.completed.contains(&dialog) {
                    self.made.insert(dialog, self.session.exchanges.len());
                    self.session.exchanges.push(Exchange { offer, outcome: Outcome::Pending });
                }
            }
            _ => {}
        }
    }

    /// `answer` to the `index`th offer: its outcome when it has none or
    /// another dialog's failure refused it, a later exchange of the same
    /// offer when it changes the offer's latest answer.
    fn answer(&mut self, index: usize, answer: Description) {
        let latest = self.latest.get(&index).copied().unwrap_or(index);
        let earlier = self.session.exchanges.get(latest).and_then(|e| match &e.outcome {
            Outcome::Answered(earlier) => Some(same_stream(earlier, &answer)),
            Outcome::Pending | Outcome::Refused(_) => None,
        });
        let Some(exchange) = self.session.exchanges.get_mut(index) else { return };
        let refused_elsewhere = self.refused_by.get(&index).is_some_and(|by| *by != answer.party);
        match (&exchange.outcome, earlier) {
            (Outcome::Pending, _) => exchange.outcome = Outcome::Answered(answer),
            (Outcome::Refused(_), _) if refused_elsewhere => {
                exchange.outcome = Outcome::Answered(answer);
                self.refused_by.remove(&index);
            }
            (Outcome::Answered(_), Some(false)) => {
                let offer = exchange.offer.clone();
                let outcome = Outcome::Answered(answer);
                self.latest.insert(index, self.session.exchanges.len());
                self.session.exchanges.push(Exchange { offer, outcome });
            }
            (Outcome::Answered(_) | Outcome::Refused(_), _) => {}
        }
    }
}

/// Whether `a` and `b` state the same stream, whatever their instants.
fn same_stream(a: &Description, b: &Description) -> bool {
    (a.rtp, a.rtcp, a.direction, &a.payload_types) == (b.rtp, b.rtcp, b.direction, &b.payload_types)
}
