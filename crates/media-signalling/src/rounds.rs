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
//! tell which dialog is attached, may send where it lets her. A dialog
//! loses its place one way ([`Rounds::lose_place`]): displaced, ended by
//! its 199 (RFC 6228) or a failure final to the INVITE (§12.3), or
//! outanswered by another dialog's 2xx; its last answer then stands aside,
//! stating its dialog's end or the offer finally answered, and once no
//! dialog is left nothing is in force. A 2xx that repeats no description
//! puts its own dialog's last answer in force again, in its description's
//! own direction.

use std::collections::{BTreeMap, BTreeSet};

use rtp_rules::{Description, Ending, Exchange, Opening, Outcome, Session};
use sip_message::sdp_doc::SdpDirection;
use sip_message::sniff;

use crate::described::{early_media, Described};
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

/// How an early dialog of an initial INVITE's offer loses its place.
#[derive(Debug, Clone, Copy)]
enum Lost<'a> {
    /// Another dialog is attached in its place; it lives on.
    Displaced,
    /// It ended by a message `by` sent: its 199 (RFC 6228), or a failure
    /// final to the INVITE (RFC 3261 §12.3), which ends every live dialog,
    /// one branch's that a forking proxy absorbs (§16.7) too. A provisional
    /// read after that final states its dialog again.
    Ended(&'a str),
    /// Another dialog's 2xx answered the INVITE. Its own end after that, by
    /// the answer to a CANCEL or a BYE, is not read: what its party sends
    /// while the call lasts is charged nothing.
    Outanswered,
}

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
    /// dialog it answers in: the ACK or the PRACK answers it. Each fork of
    /// an INVITE with no offer makes one, held by both its ends whichever
    /// dialog an element attaches: what the element keeps of another fork
    /// may be charged to it.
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
    /// `message`, carrying `described` when it carries a description.
    pub(crate) fn feed(&mut self, message: &Message<'_>, described: Option<Described>) {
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
                self.inside(message, &transaction, &to_tag, status);
                self.response(message, transaction, &to_tag, status, described)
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
    /// carries: the attached dialog's answer put in force, the dialog it
    /// displaces losing its place, and `tag`'s own, where it stands aside
    /// and differs from the one last held for it, an exchange that holds
    /// `tag` alone (RFC 3261 §13.2.1), from `message` on.
    fn stated(&mut self, index: usize, tag: &str, message: &Message<'_>) {
        if let Some(displaced) = self.put_in_force(index, message) {
            self.lose_place(index, &[displaced], Lost::Displaced, message);
        }
        let Some(aside) = self.early.get(&index).and_then(|e| e.aside(tag)) else { return };
        let dialog = (index, tag.to_string());
        if self.held.get(&dialog).is_some_and(|last| !differs(last, &aside)) {
            return;
        }
        let aside = at_message(aside, message);
        self.held.insert(dialog, aside.clone());
        self.push_unfollowed(index, aside, None);
    }

    /// The early dialogs `tags` of the `index`th offer lost their place at
    /// `message` as `lost` says, the one way every loss takes: each that
    /// answered, an exchange of its last answer holding its party alone
    /// (RFC 3261 §13.2.1), so that the relay's duties on its port follow it
    /// no more and the caller sends under it only while it is displaced and
    /// live. An ended dialog leaves the session then and, where it was
    /// attached, the next dialog in force takes its place, or nothing.
    fn lose_place(&mut self, index: usize, tags: &[String], lost: Lost<'_>, message: &Message<'_>) {
        let mut answers = Vec::new();
        for tag in tags {
            let dialog = (index, tag.clone());
            let answer = match lost {
                Lost::Displaced => self.early.get(&index).and_then(|e| e.aside(tag)),
                Lost::Ended(_) | Lost::Outanswered => self.held.remove(&dialog),
            };
            if let Some(answer) = answer {
                answers.push(at_message(answer, message));
            }
        }
        if let Lost::Ended(_) = lost {
            let attached = self.attached.get(&index).is_some_and(|a| tags.contains(a));
            if let Some(early) = self.early.get_mut(&index) {
                for tag in tags {
                    early.ends(tag);
                }
            }
            if attached {
                self.put_in_force(index, message);
            }
        }
        for answer in answers {
            let dialog_ended = match lost {
                Lost::Displaced => {
                    self.held.insert((index, answer.party.clone()), answer.clone());
                    None
                }
                Lost::Ended(by) => Some(Ending { by: by.to_string(), at: message.at }),
                Lost::Outanswered => None,
            };
            self.push_unfollowed(index, answer, dialog_ended);
        }
    }

    /// An exchange of the `index`th offer that holds `answer`'s author
    /// alone, its dialog ended where `dialog_ended` says so. The 2xx that
    /// answers the offer states it finally answered ([`Rounds::close_early`]).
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

    /// The `index`th offer's attached early dialog's answer put in force
    /// from `message` on, or nothing once no live dialog answered; the
    /// tag of the dialog it displaces, if any.
    fn put_in_force(&mut self, index: usize, message: &Message<'_>) -> Option<String> {
        let early = self.early.get_mut(&index)?;
        let answer = at_message(early.in_force()?, message);
        let displaced = match early.attached_tag() {
            Some(tag) => {
                self.held.insert((index, tag.clone()), answer.clone());
                self.attached.insert(index, tag.clone()).filter(|was| *was != tag)
            }
            None => self.attached.remove(&index),
        };
        self.answer(index, answer);
        displaced
    }

    /// A request's description, `described`: the answer an ACK or a PRACK
    /// (its `rack` naming the INVITE's CSeq) gives an offer a response made
    /// in the dialog `to_tag` names, else an offer, `initial` when an
    /// initial INVITE carries it. Both ends follow an offer answered inside
    /// an early dialog (RFC 3311), attached or not.
    fn request(
        &mut self,
        transaction: Transaction,
        to_tag: &str,
        initial: bool,
        rack: Option<u32>,
        described: Option<Described>,
    ) {
        let Some(Described { media_line, description, .. }) = described else { return };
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
    /// names, carrying `described` when it carries a description. A
    /// provisional to an initial INVITE whose audio line is refused states
    /// nothing to the order of its early dialogs, as one with no
    /// description, and stays its dialog's own answer, which a 2xx
    /// repeating no description puts in force; a final answer refusing it
    /// answers its offer.
    fn response(
        &mut self,
        message: &Message<'_>,
        transaction: Transaction,
        to_tag: &str,
        status: u16,
        described: Option<Described>,
    ) {
        let refused = described.as_ref().is_some_and(|d| d.refused);
        let description = described.map(|d| d.description);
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
                self.lose_place(index, &live, Lost::Ended(to_tag), message);
            }
            (Some(index), _) if status < 200 && self.answered.contains(&index) => {}
            (Some(index), answer) if status < 200 && self.early.contains_key(&index) => {
                let opens = status > 100;
                let answer = answer.filter(|_| opens);
                if let Some(answer) = &answer {
                    self.own.insert((index, to_tag.to_string()), answer.clone());
                }
                if status == 199 {
                    self.lose_place(index, &[to_tag.to_string()], Lost::Ended(to_tag), message);
                    return;
                }
                let early_media = self.early_media(message.raw, index);
                let stream = answer.filter(|_| !refused);
                if let Some(early) = self.early.get_mut(&index) {
                    early.states(to_tag, stream, early_media, opens);
                }
                self.stated(index, to_tag, message);
            }
            (Some(index), Some(answer))
                if binding || (status > 100 && self.opening.contains_key(&index)) =>
            {
                self.own.insert((index, to_tag.to_string()), answer.clone());
                if status >= 200 {
                    self.close_early(index, to_tag, message);
                }
                self.answer(index, answer);
            }
            (Some(index), None) if (200..300).contains(&status) && transaction.2 == "INVITE" => {
                let answering = (index, to_tag.to_string());
                self.close_early(index, to_tag, message);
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

    /// The `index`th offer's early dialogs closed by `message`, the 2xx of
    /// the dialog `answering` to its INVITE: the dialog attached, where
    /// another, losing its place, and every answer of a dialog the offerer
    /// does not follow stating the offer finally answered then.
    fn close_early(&mut self, index: usize, answering: &str, message: &Message<'_>) {
        if !self.early.contains_key(&index) {
            return;
        }
        if let Some(attached) = self.attached.remove(&index).filter(|a| a != answering) {
            self.lose_place(index, &[attached], Lost::Outanswered, message);
        }
        self.early.remove(&index);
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
