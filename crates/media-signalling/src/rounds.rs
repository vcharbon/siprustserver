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
//! Before an initial INVITE's 2xx, the answer in force is its attached
//! early dialog's ([`Early`]), narrowed by the `P-Early-Media` the
//! dialog's messages toward the caller state (RFC 5009 Table 1: a
//! provisional, with or without a description, the 2xx to her PRACK or
//! UPDATE, and the callee's own UPDATE once a 2xx answers it); a later
//! message with none keeps it (§8). Another early dialog that answered
//! speaks under its own answer, so narrowed: an exchange of the same offer
//! that holds that dialog alone, read when another dialog displaces it and
//! again when that answer changes; until the 2xx the caller, who cannot
//! tell which dialog is attached, may send where it lets her. An early
//! dialog's 199 (RFC 6228) and a failure final to the INVITE (§12.3) end
//! it: its last answer, an exchange that holds it alone and states its
//! dialog's end. The 2xx ends the early phase: each answer aside states
//! the offer finally answered, and a 2xx that repeats no description puts
//! its own dialog's last answer in force again, in its description's own
//! direction.

use std::collections::{BTreeMap, BTreeSet};

use rtp_rules::{Description, Ending, Exchange, Opening, Outcome, Session};
use sip_message::sdp_doc::SdpDirection;
use sip_message::sniff;

use crate::described::early_media;
use crate::early::{differs, same_stream, Early};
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
    /// The offers an initial INVITE carried, by their index, with the media
    /// line of the audio stream each describes: an unreliable provisional's
    /// description answers one, and a message of its early dialogs with no
    /// description states its `P-Early-Media` on that line (RFC 5009 §8).
    opening: BTreeMap<usize, usize>,
    /// Each dialog's last answer to an offer, in its description's own
    /// direction.
    own: BTreeMap<Answering, Description>,
    /// The early dialogs of each initial INVITE's offer, until its 2xx.
    early: BTreeMap<usize, Early>,
    /// The initial INVITE's offers a 2xx answered: a later provisional to
    /// it puts nothing in force.
    answered: BTreeSet<usize>,
    /// The offer of each caller's initial INVITE, by her From tag.
    callers: BTreeMap<String, usize>,
    /// The early media each callee's UPDATE toward the caller states, by
    /// its transaction, until a final answers it.
    updates: BTreeMap<Transaction, SdpDirection>,
    /// The exchange each offer's latest answer is in.
    latest: BTreeMap<usize, usize>,
    /// Each early dialog's answer as an exchange last held it for that
    /// dialog, in force or aside, narrowed by its early media.
    held: BTreeMap<Answering, Description>,
    /// The To tag of the early dialog whose answer each initial INVITE's
    /// offer put in force last, by the offer's index.
    attached: BTreeMap<usize, String>,
}

impl Rounds {
    /// `message`, carrying `described` when it carries a description: the
    /// media line of its audio stream and what it states of it.
    pub(crate) fn feed(&mut self, message: &Message<'_>, described: Option<(usize, Description)>) {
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
                let callers = self.callers.get(&to_tag).copied();
                if let Some(index) = callers.filter(|_| transaction.2 == "UPDATE") {
                    if let Some(stated) = self.early_media(raw, index) {
                        self.updates.insert(transaction.clone(), stated);
                    }
                }
                self.request(transaction, &to_tag, initial, rack, described)
            }
            Some(status) => {
                let description = described.map(|(_, description)| description);
                self.inside(message, &transaction, &to_tag, status);
                self.response(message, transaction, &to_tag, status, description)
            }
        }
    }

    /// The direction `raw`'s `P-Early-Media` states for the audio stream of
    /// the `index`th offer, an initial INVITE's.
    fn early_media(&self, raw: &[u8], index: usize) -> Option<SdpDirection> {
        early_media(raw, self.opening.get(&index).copied())
    }

    /// A response of `status` to `transaction`, a PRACK or an UPDATE, in
    /// the early dialog `to_tag` names: a 2xx toward the caller (to her
    /// PRACK or UPDATE) states its dialog's early media, and a 2xx to the
    /// callee's UPDATE the early media that UPDATE stated (RFC 5009 Table
    /// 1); a final that is no 2xx states nothing.
    fn inside(
        &mut self,
        message: &Message<'_>,
        transaction: &Transaction,
        to_tag: &str,
        status: u16,
    ) {
        let (from_tag, _, method) = transaction;
        if !matches!(method.as_str(), "PRACK" | "UPDATE") || status < 200 {
            return;
        }
        let pending = self.updates.remove(transaction);
        if status >= 300 {
            return;
        }
        let stated = match (self.callers.get(from_tag), self.callers.get(to_tag)) {
            (Some(index), _) => self.early_media(message.raw, *index).map(|s| (*index, to_tag, s)),
            (None, Some(index)) => pending.map(|s| (*index, from_tag.as_str(), s)),
            (None, None) => None,
        };
        let Some((index, dialog, stated)) = stated else { return };
        if let Some(early) = self.early.get_mut(&index) {
            early.states(dialog, None, Some(stated), false);
            self.stated(index, dialog, message);
        }
    }

    /// The early dialog `tag` of the `index`th offer stated what `message`
    /// carries: the attached dialog's answer put in force, and `tag`'s own,
    /// where it stands aside and differs from the one last held for it, an
    /// exchange that holds `tag` alone (RFC 3261 §13.2.1), from `message`
    /// on.
    fn stated(&mut self, index: usize, tag: &str, message: &Message<'_>) {
        self.put_in_force(index, message);
        let Some(aside) = self.early.get(&index).and_then(|e| e.aside(tag)) else { return };
        let dialog = (index, tag.to_string());
        if self.held.get(&dialog).is_some_and(|last| !differs(last, &aside)) {
            return;
        }
        self.set_aside(index, aside, message);
    }

    /// `answer`, an early dialog's of the `index`th offer, standing aside
    /// from `message` on: an exchange that holds that dialog alone (RFC 3261
    /// §13.2.1), the answer last held for it.
    fn set_aside(&mut self, index: usize, answer: Description, message: &Message<'_>) {
        let answer = at_message(answer, message);
        self.held.insert((index, answer.party.clone()), answer.clone());
        self.push_unfollowed(index, answer, None);
    }

    /// The early dialog `tag` of the `index`th offer ended at `message`,
    /// sent by `by` (its own 199, RFC 6228; a failure final to the INVITE,
    /// RFC 3261 §12.3): its answer as last held, an exchange that holds
    /// `tag` alone and states its dialog's end, so that `tag` leaves the
    /// session then. Nothing where `tag` never answered.
    fn dialog_ends(&mut self, index: usize, tag: &str, by: &str, message: &Message<'_>) {
        let Some(answer) = self.held.remove(&(index, tag.to_string())) else { return };
        let ended = Ending { by: by.to_string(), at: message.at };
        self.push_unfollowed(index, at_message(answer, message), Some(ended));
    }

    /// An exchange of the `index`th offer that holds `answer`'s author
    /// alone, its dialog ended where `dialog_ended` says so.
    fn push_unfollowed(&mut self, index: usize, answer: Description, dialog_ended: Option<Ending>) {
        let Some(offer) = self.session.exchanges.get(index).map(|e| e.offer.clone()) else {
            return;
        };
        self.session.exchanges.push(Exchange {
            offer,
            outcome: Outcome::Answered(answer),
            opening: Opening::Unfollowed,
            dialog_ended,
            offer_answered: None,
        });
    }

    /// The `index`th offer's attached early dialog's answer put in force,
    /// from `message` on; the dialog it displaces, where one is live and
    /// answered, standing aside from then.
    fn put_in_force(&mut self, index: usize, message: &Message<'_>) {
        let Some(answer) = self.early.get_mut(&index).and_then(Early::in_force) else { return };
        let answer = at_message(answer, message);
        let party = answer.party.clone();
        let displaced = self.attached.insert(index, party.clone()).filter(|was| *was != party);
        self.held.insert((index, party), answer.clone());
        self.answer(index, answer);
        let Some(displaced) = displaced else { return };
        if let Some(aside) = self.early.get(&index).and_then(|e| e.aside(&displaced)) {
            self.set_aside(index, aside, message);
        }
    }

    /// A request's description, `described` with its audio stream's media
    /// line: the answer an ACK or a PRACK (its `rack` naming the INVITE's
    /// CSeq) gives an offer a response made in the dialog `to_tag` names,
    /// else an offer, `initial` when an initial INVITE carries it.
    fn request(
        &mut self,
        transaction: Transaction,
        to_tag: &str,
        initial: bool,
        rack: Option<u32>,
        described: Option<(usize, Description)>,
    ) {
        let Some((media_line, description)) = described else { return };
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
            self.opening.insert(index, media_line);
            self.callers.insert(tag.clone(), index);
            self.early.insert(index, Early::default());
        }
        self.offered.insert(transaction, index);
        self.session.exchanges.push(Exchange::offered(description, Outcome::Pending));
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
                let live = self.early.get(&index).map(Early::tags).unwrap_or_default();
                for tag in live {
                    if let Some(early) = self.early.get_mut(&index) {
                        early.ends(&tag);
                    }
                    self.dialog_ends(index, &tag, to_tag, message);
                }
            }
            (Some(index), _) if status < 200 && self.answered.contains(&index) => {}
            (Some(index), answer) if status < 200 && self.early.contains_key(&index) => {
                let opens = status > 100;
                let answer = answer.filter(|_| opens);
                if let Some(answer) = &answer {
                    self.own.insert((index, to_tag.to_string()), answer.clone());
                }
                let early_media = self.early_media(message.raw, index);
                if let Some(early) = self.early.get_mut(&index) {
                    match status {
                        199 => early.ends(to_tag),
                        _ => early.states(to_tag, answer, early_media, opens),
                    }
                }
                self.stated(index, to_tag, message);
                if status == 199 {
                    self.dialog_ends(index, to_tag, to_tag, message);
                }
            }
            (Some(index), Some(answer))
                if binding || (status > 100 && self.opening.contains_key(&index)) =>
            {
                self.own.insert((index, to_tag.to_string()), answer.clone());
                if status >= 200 {
                    self.close_early(index, message);
                }
                self.answer(index, answer);
            }
            (Some(index), None) if (200..300).contains(&status) && transaction.2 == "INVITE" => {
                let answering = (index, to_tag.to_string());
                self.close_early(index, message);
                if let Some(own) = self.own.get(&answering) {
                    self.answer(index, at_message(own.clone(), message));
                }
            }
            (None, Some(offer)) if binding && transaction.2 == "INVITE" => {
                let dialog = (transaction.0, transaction.1, to_tag.to_string());
                if !self.made.contains_key(&dialog) && !self.completed.contains(&dialog) {
                    self.made.insert(dialog, self.session.exchanges.len());
                    self.session.exchanges.push(Exchange::offered(offer, Outcome::Pending));
                }
            }
            _ => {}
        }
    }

    /// The `index`th offer's early dialogs closed by `message`, a 2xx to its
    /// INVITE: every answer of a dialog the offerer does not follow states
    /// the offer finally answered then.
    fn close_early(&mut self, index: usize, message: &Message<'_>) {
        if self.early.remove(&index).is_none() {
            return;
        }
        self.answered.insert(index);
        let Some(offer) = self.session.exchanges.get(index).map(|e| e.offer.clone()) else {
            return;
        };
        let aside = |x: &&mut Exchange| !x.holds_offerer() && x.offer == offer;
        for x in self.session.exchanges.iter_mut().filter(aside) {
            x.offer_answered = Some(message.at);
        }
    }

    /// `answer` to the `index`th offer: its outcome when it has none or
    /// another dialog's failure refused it, a later exchange of the same
    /// offer, opened by this answer, when it changes the offer's latest
    /// answer or its author (in SIP, the early dialog attached).
    fn answer(&mut self, index: usize, answer: Description) {
        let latest = self.latest.get(&index).copied().unwrap_or(index);
        let earlier = self.session.exchanges.get(latest).and_then(|e| match &e.outcome {
            Outcome::Answered(earlier) => {
                Some(earlier.party == answer.party && same_stream(earlier, &answer))
            }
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
                self.session.exchanges.push(Exchange {
                    offer,
                    outcome,
                    opening: Opening::Answer,
                    dialog_ended: None,
                    offer_answered: None,
                });
            }
            (Outcome::Answered(_) | Outcome::Refused(_), _) => {}
        }
    }
}

/// `description` as `message` states it: sent and delivered at its
/// instants.
fn at_message(description: Description, message: &Message<'_>) -> Description {
    let at = message.at;
    Description { sent_ms: at.sent_ms, delivered_ms: at.delivered_ms, ..description }
}
