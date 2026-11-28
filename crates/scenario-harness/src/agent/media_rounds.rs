//! One Call-ID's offers and their outcomes, as the media rules read them
//! off its SIP (RFC 3261 §13.2.1, §14; RFC 3262 §5; RFC 3311 §5; RFC 3264
//! §4): a request's description is an offer, answered by a 2xx or a
//! reliable provisional to it, refused by a failure final; a 2xx or a
//! reliable provisional that answers no offer makes one, answered by the
//! ACK or the PRACK. An unreliable provisional's description answers the
//! session's opening offer at once, so early media is in force from it.

use std::collections::{BTreeMap, BTreeSet};

use rtp_rules::{Description, Exchange, Instants, Outcome, Session};
use sip_message::sniff;
use sip_net_testkit::RecordedSipEntry;

/// A request by its sender's From tag, CSeq number and method.
type Transaction = (String, u32, String);

/// One Call-ID's session and the offers that wait for their outcome.
#[derive(Debug, Default)]
pub(super) struct Rounds {
    pub session: Session,
    /// The offer each request carried, by its transaction.
    offered: BTreeMap<Transaction, usize>,
    /// The offer a 2xx or a reliable provisional made, by the transaction
    /// of the INVITE it answers: the ACK or the PRACK answers it.
    made: BTreeMap<(String, u32), usize>,
    /// The offers an initial INVITE carried: an unreliable provisional's
    /// description answers one.
    opening: BTreeSet<usize>,
}

impl Rounds {
    /// `entry`, carrying `description` when it carries one.
    pub(super) fn feed(&mut self, entry: &RecordedSipEntry, description: Option<Description>) {
        let raw = &entry.raw;
        let Some(cseq) = sniff::cseq_number(raw) else { return };
        let Some(method) = sniff::cseq_method_token(raw) else { return };
        let from_tag = sniff::from_tag(raw);
        let transaction = (from_tag.clone(), cseq, method.clone());
        match sniff::resp_status(raw) {
            None => {
                let initial = method == "INVITE" && sniff::to_tag(raw).is_empty();
                let rack = sniff::rack_cseq(raw);
                self.request(transaction, initial, rack, description)
            }
            Some(status) => self.response(entry, transaction, status, description),
        }
    }

    /// A request's `description`: the answer an ACK or a PRACK (its `rack`
    /// naming the INVITE's CSeq) gives an offer a response made, else an
    /// offer, `initial` when an initial INVITE carries it.
    fn request(
        &mut self,
        transaction: Transaction,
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
            if let Some(index) = self.made.remove(&(tag.clone(), invite)) {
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

    fn response(
        &mut self,
        entry: &RecordedSipEntry,
        transaction: Transaction,
        status: u16,
        description: Option<Description>,
    ) {
        let offered = self.offered.get(&transaction).copied();
        let reliable = sniff::identity(&entry.raw).reliable;
        let binding = (200..300).contains(&status) || ((101..200).contains(&status) && reliable);
        match (offered, description) {
            (Some(index), _) if status >= 300 => {
                let at = Instants { sent_ms: entry.sent_ms, delivered_ms: entry.received_ms };
                if let Some(e) = self.session.exchanges.get_mut(index) {
                    if e.outcome == Outcome::Pending {
                        e.outcome = Outcome::Refused(at);
                    }
                }
            }
            (Some(index), Some(answer))
                if binding || (status > 100 && self.opening.contains(&index)) =>
            {
                self.answer(index, answer);
            }
            (None, Some(offer)) if binding && transaction.2 == "INVITE" => {
                let invite = (transaction.0, transaction.1);
                if !self.made.contains_key(&invite) {
                    self.made.insert(invite, self.session.exchanges.len());
                    self.session.exchanges.push(Exchange { offer, outcome: Outcome::Pending });
                }
            }
            _ => {}
        }
    }

    /// `answer` to the `index`th offer: its outcome when it has none, a
    /// later exchange of the same offer when it changes the answer it had.
    fn answer(&mut self, index: usize, answer: Description) {
        let Some(exchange) = self.session.exchanges.get_mut(index) else { return };
        match &exchange.outcome {
            Outcome::Pending => exchange.outcome = Outcome::Answered(answer),
            Outcome::Answered(earlier) if !same_stream(earlier, &answer) => {
                let offer = exchange.offer.clone();
                let outcome = Outcome::Answered(answer);
                self.session.exchanges.push(Exchange { offer, outcome });
            }
            Outcome::Answered(_) | Outcome::Refused(_) => {}
        }
    }
}

/// Whether `a` and `b` state the same stream, whatever their instants.
fn same_stream(a: &Description, b: &Description) -> bool {
    (a.rtp, a.rtcp, a.direction, &a.payload_types) == (b.rtp, b.rtcp, b.direction, &b.payload_types)
}
