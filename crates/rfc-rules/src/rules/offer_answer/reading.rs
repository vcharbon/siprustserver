//! The one walk over the wire every round-reading rule of the family reads.

use std::collections::{BTreeMap, BTreeSet};

use sip_message::exchange::{DialogSide, ProvisionalId};
use sip_message::sniff;

use crate::wire::{Kind, Msg, WireView};

use super::doc::Doc;
use super::records::{
    txn_of, AckRound, AckSighting, AgentKey, AgentState, AnswerDue, Answered, DelayedAck, Dialog,
    OfferStep, OriginStep, ReAnswer, ReliableOffer, Round, RoundKey,
};
use super::stream::{dialog_of, steps_the_session, SessionStream};
use super::update_faces::{EarlyOffer, UpdateFinal, UpdateTake};

/// Whether the description a response carries BINDS as the round's answer on
/// its dialog: a final does (§13.2.1), and so does a reliable provisional — one
/// carrying BOTH `Require: 100rel` and an `RSeq` (RFC 3262 §5, the
/// [`prack`](super::super::prack) reading). An unreliable provisional's
/// description is early media the peer may re-latch on and states no answer; a
/// vantage that carried no header bytes cannot tell, and the conservative
/// reading is that it binds nothing.
pub(super) fn binds(status: u16, msg: &Msg) -> bool {
    if status >= 200 {
        return true;
    }
    msg.head.as_deref().is_some_and(|h| sniff::require_has_100rel(h) && sniff::rseq_of(h).is_some())
}

/// Whether a method's description is an OFFER whose answer the 2xx to that
/// same transaction owes ([`Final2xxAnswersTheOffer`](super::Final2xxAnswersTheOffer)):
/// `INVITE` (§13.2.1) and `UPDATE` (RFC 3311 §5.1). An `OPTIONS` body is a
/// capability set (§11.2), owed no answer. A `PRACK` description that answers
/// a reliable provisional's offer opens no round; one that offers is answered
/// in the PRACK's 2xx (RFC 3262 §5), which that rule does not judge.
fn offer_answer_method(method: &str) -> bool {
    ["INVITE", "UPDATE"].iter().any(|m| method.eq_ignore_ascii_case(m))
}

/// What one view says about the offer/answer exchanges it carried.
///
/// The occasion collections are the obligations' subjects; `docs` is the
/// per-message description all of them read facts off — `m=` list, `t=` line,
/// direction attributes, rtpmaps and ports included — parsed once. A rule that
/// needs a fact about a message reaches it by that message's view index.
///
/// A message that DECLARED a description is one, read or not: the walk opens
/// and closes rounds on `described`, so a description the reading cannot parse
/// is still the offer or the answer it was sent as, never an absence. A rule
/// whose round rests on one ([`Reading::unreadable`]) decides nothing. Where
/// the description could state nothing anyway — on an unreliable provisional,
/// which binds no answer — an unreadable one is no description, and it is no
/// step of the agent's stream of descriptions.
///
/// Two of the collections are TIMELINES rather than end states, because their
/// readers judge what an agent knew when it acted: `offer_steps` says which of
/// an agent's own rounds were still open at the moment it sent each offer (an
/// agent's `answered` map is its final state and cannot answer that), and
/// `sent_streams` is the agent's own descriptions in send order, one stream
/// per dialog ([`SessionStreams`](super::stream::SessionStreams)), whatever
/// their `o=` lines say (`origin_steps` skips the ones no origin reader
/// accepts). The three readers of an agent's later descriptions against its
/// earlier ones read those streams and nothing else.
#[derive(Default)]
pub(crate) struct Reading<'a> {
    pub(super) docs: Vec<Option<Doc>>,
    /// Per message: it declared a session description (RFC 3261 §20.15).
    pub(super) described: Vec<bool>,
    pub(super) acks: Vec<AckSighting<'a>>,
    pub(super) answers: Vec<Answered<'a>>,
    /// Every description an agent sent against its previous one with a
    /// readable `o=` line on the same session stream. Read by
    /// [`SdpOriginContinuity`](super::SdpOriginContinuity).
    pub(super) origin_steps: Vec<OriginStep<'a>>,
    /// Descriptions an agent sent whose `o=` line no reader accepts, after a
    /// readable one on the same session stream.
    pub(super) unreadable_origins: Vec<OriginStep<'a>>,
    /// Every offer an agent SENT, with what was pending when it went out. Read
    /// by [`NoNewOfferWhileOfferPending`](super::NoNewOfferWhileOfferPending).
    pub(super) offer_steps: Vec<OfferStep<'a>>,
    /// Every non-failure final an agent sent on a round it took an offer for,
    /// in send order. Read by [`Final2xxAnswersTheOffer`](super::Final2xxAnswersTheOffer).
    pub(super) answers_due: Vec<AnswerDue<'a>>,
    /// Every binding description an agent sent onto a dialog whose answer it
    /// had already stated, and every 2xx description it sent on an early
    /// dialog whose offer its reliable provisional made and a PRACK answered,
    /// in send order. Read by
    /// [`SecondAnswerRepeatsTheFirst`](super::SecondAnswerRepeatsTheFirst).
    pub(super) re_answers: Vec<ReAnswer<'a>>,
    /// Every ACK an agent sent acknowledging a delayed-offer 2xx — the round's
    /// answer is owed in it — with the offer it owed. Read by
    /// [`DelayedOfferAnsweredInAck`](super::DelayedOfferAnsweredInAck).
    pub(super) delayed_acks: Vec<DelayedAck<'a>>,
    /// Per agent, call and dialog, the descriptions that agent SENT that are
    /// steps of a session, in send order. Read by
    /// [`ReOfferMLineCountMonotonic`](super::ReOfferMLineCountMonotonic)
    /// (consecutive readable pairs) and
    /// [`PayloadTypeMappingStable`](super::PayloadTypeMappingStable) (the
    /// payload-type bindings the whole stream states).
    pub(super) sent_streams: Vec<SessionStream>,
    /// The view index of every offer an agent sent that was refused
    /// ([`Round::refused`]): the session stays as it was (RFC 3264 §8). Read by
    /// [`ReOfferMLineCountMonotonic`](super::ReOfferMLineCountMonotonic).
    pub(super) refused_offers: BTreeSet<usize>,
    /// Every UPDATE offer an agent sent in an early dialog, with how far RFC
    /// 3311 §5.1 had gone there. Read by
    /// [`EarlyUpdateOfferAfterReliableAnswer`](super::EarlyUpdateOfferAfterReliableAnswer).
    pub(super) early_offers: Vec<EarlyOffer<'a>>,
    /// Every UPDATE an agent took, with what was pending at it then.
    pub(super) update_takes: Vec<UpdateTake>,
    /// Every final an agent sent to an UPDATE offer it took. Read by
    /// [`UpdateOfferRefusedWhileOfferPending`](super::UpdateOfferRefusedWhileOfferPending).
    pub(super) update_finals: Vec<UpdateFinal<'a>>,
}

impl<'a> Reading<'a> {
    pub(crate) fn of(wire: &WireView<'a>) -> Self {
        let msgs = wire.msgs;
        let mut seen = Reading {
            docs: msgs.iter().map(Doc::of).collect(),
            described: msgs.iter().map(|m| m.sdp().is_some()).collect(),
            ..Reading::default()
        };
        let parties = wire.parties();
        let mut agents: BTreeMap<AgentKey<'a>, AgentState<'a>> = BTreeMap::new();
        let mut reliables = BTreeSet::new();
        for (mi, msg) in msgs.iter().enumerate() {
            if !first_copy_of_reliable(&mut reliables, msg) {
                continue;
            }
            let (sender, taker) = (parties.sent_by(msg), parties.took(msg));
            seen.absorb(&mut agents, mi, msg, sender, true);
            if taker != sender {
                seen.absorb(&mut agents, mi, msg, taker, false);
            }
        }
        for state in agents.into_values() {
            let refused = state.rounds.iter().filter(|r| r.offer_sent && r.refused());
            seen.refused_offers.extend(refused.map(|r| r.offer));
            for stream in state.streams.into_streams() {
                seen.note_origins(msgs, &stream);
                seen.sent_streams.push(stream);
            }
        }
        seen
    }

    /// Record each of a stream's own descriptions against its predecessor with
    /// a readable `o=` line — none before the first such description.
    fn note_origins(&mut self, msgs: &'a [Msg], stream: &SessionStream) {
        let mut prior = None;
        for (i, &mi) in stream.msgs.iter().enumerate() {
            let has_origin = self.docs[mi].as_ref().is_some_and(|d| d.origin.is_some());
            if let Some(prior) = prior.filter(|_| i >= stream.own_from) {
                let msg = &msgs[mi];
                let step = OriginStep {
                    msg: mi,
                    src: msg.src.as_str(),
                    dst: msg.dst.as_str(),
                    cseq: msg.cseq,
                    prior,
                };
                if has_origin {
                    self.origin_steps.push(step);
                } else {
                    self.unreadable_origins.push(step);
                }
            }
            if has_origin {
                prior = Some(mi);
            }
        }
    }

    /// The agent's own most recent offer still awaiting an answer, as of the
    /// point the walk has reached, else the most recent session offer it took
    /// and has neither answered nor refused — `None` where none is
    /// outstanding. A round of the new offer's `dialog` counts, and one of the
    /// request that creates it while no answer reached that dialog: each fork's
    /// early dialog walks rounds of its own (RFC 3261 §13.1). A taken offer of
    /// the CSeq `cseq` the new one rides is that request, passed on by a hop: no
    /// offer of the hop's to answer. An own offer whose transaction timed out by
    /// `at_us` awaits none.
    fn pending_offer<'s>(
        state: &'s AgentState<'a>,
        cseq: u32,
        dialog: Dialog<'a>,
        at_us: u64,
    ) -> Option<&'s Round<'a>> {
        let open = |r: &&Round<'a>| {
            let same = r.offer_dialog.is_none() || dialog.is_none() || r.offer_dialog == dialog;
            let answered = match dialog {
                Some(_) => r.answered.contains_key(&dialog),
                None => !r.answered.is_empty(),
            };
            same && !answered && !r.rejected && !r.timed_out(at_us)
        };
        let mut rounds = state.rounds.iter().rev();
        rounds.clone().filter(|r| r.offer_sent).find(open).or_else(|| {
            rounds.find(|r| !r.offer_sent && r.session && r.offer_cseq != cseq && open(r))
        })
    }

    /// Whether the message at `mi` declared a description the reading cannot
    /// parse: present in the round, its facts unreadable.
    pub(super) fn unreadable(&self, mi: usize) -> bool {
        self.described[mi] && self.docs[mi].is_none()
    }

    /// The offer and the answer of one round an agent closed, where both read.
    /// A round resting on an unreadable description yields none, and the rule
    /// reading it has no occasion there.
    pub(super) fn round_docs(&self, a: &Answered<'_>) -> Option<(&Doc, &Doc)> {
        Some((self.docs[a.offer].as_ref()?, self.docs[a.msg].as_ref()?))
    }

    /// Record an offer about to open a round, with the agent's own round that
    /// was still open at that moment. Called BEFORE the new round is pushed, so
    /// the pending one is a genuine predecessor; a taken offer states no act of
    /// this agent's and is passed over.
    fn note_offer(&mut self, state: &AgentState<'a>, mi: usize, msg: &'a Msg, sent: bool) {
        if !sent {
            return;
        }
        let pending = Reading::pending_offer(state, msg.cseq, dialog_of(msg), msg.at_us);
        self.offer_steps.push(OfferStep {
            msg: mi,
            src: msg.src.as_str(),
            dst: msg.dst.as_str(),
            cseq: msg.cseq,
            pending: pending.map(|r| r.offer),
            pending_cseq: pending.map_or(0, |r| r.offer_cseq),
            pending_taken: pending.is_some_and(|r| !r.offer_sent),
            pending_silent: pending.is_some_and(|r| r.silent_since.is_some()),
        });
    }

    /// Absorb one message into ONE agent's state. `sent` says which side of the
    /// hop that agent is on: the same bytes open a round the sender drove and a
    /// round its peer took.
    ///
    /// **A repeat states no new act.** Retransmitting until answered is
    /// required behaviour (§17), so a repeated offer re-opens nothing, a
    /// repeated answer closes nothing twice, and a repeated ACK is not a second
    /// ACK — the whole absorb is skipped for one.
    fn absorb(
        &mut self,
        agents: &mut BTreeMap<AgentKey<'a>, AgentState<'a>>,
        mi: usize,
        msg: &'a Msg,
        agent: &'a str,
        sent: bool,
    ) {
        if msg.repeat {
            return;
        }
        let key = AgentKey { agent, call_id: msg.call_id.as_str() };
        let state = agents.entry(key).or_default();
        let dialog = dialog_of(msg);
        let readable = self.docs[mi].is_some();
        let has_doc = readable
            || (self.described[mi] && msg.status().is_none_or(|status| binds(status, msg)));

        if sent && has_doc && steps_the_session(msg) {
            state.streams.push(msg, mi);
        }
        self.watch_update(state, mi, msg, sent, dialog, has_doc);

        match &msg.kind {
            Kind::Request { method } if method.eq_ignore_ascii_case("ACK") => {
                self.absorb_ack(state, mi, msg, sent, dialog, has_doc);
            }
            Kind::Request { method } => {
                if !has_doc {
                    if method.eq_ignore_ascii_case("INVITE") && msg.body.is_some() {
                        state.offerless_invites.insert((msg.cseq, sent, dialog));
                    }
                    return;
                }
                if method.eq_ignore_ascii_case("PRACK")
                    && self.answer_in_prack(state, mi, msg, sent, dialog)
                {
                    return;
                }
                let round_key = RoundKey {
                    cseq: msg.cseq,
                    method: method.to_ascii_uppercase(),
                    request_sent_by_agent: sent,
                    dialog,
                };
                if state.round_at.contains_key(&round_key) {
                    return;
                }
                self.note_offer(state, mi, msg, sent);
                state.round_at.insert(round_key, state.rounds.len());
                state.rounds.push(Round {
                    offer: mi,
                    offer_cseq: msg.cseq,
                    offer_sent: sent,
                    offer_dialog: dialog,
                    session: offer_answer_method(method) || method.eq_ignore_ascii_case("PRACK"),
                    answered: BTreeMap::new(),
                    bound: BTreeMap::new(),
                    rejected: false,
                    silent_since: Some(msg.at_us),
                    offer_txn: txn_of(msg),
                });
            }
            Kind::Response { status } => {
                for round in state.rounds.iter_mut().filter(|r| r.answered_by(msg, sent)) {
                    round.silent_since = None;
                }
                if let Some(ri) =
                    RoundKey::lookup(&state.round_at, msg.cseq, &msg.cseq_method, !sent, dialog)
                {
                    state.rounds[ri].silent_since = None;
                    state.rounds[ri].rejected |= *status >= 300;
                }
                if !(101..300).contains(status) {
                    return;
                }
                // A response travels opposite to the request it answers.
                let request_sent_by_agent = !sent;
                let round =
                    RoundKey::lookup(&state.round_at, msg.cseq, &msg.cseq_method, !sent, dialog);
                match round {
                    Some(ri) => {
                        let offer_dialog = state.rounds[ri].offer_dialog;
                        let same_dialog =
                            offer_dialog == Dialog::default() || offer_dialog == dialog;
                        if sent
                            && same_dialog
                            && *status >= 200
                            && offer_answer_method(&msg.cseq_method)
                        {
                            self.answers_due.push(AnswerDue {
                                msg: mi,
                                src: msg.src.as_str(),
                                dst: msg.dst.as_str(),
                                status: *status,
                                offer: state.rounds[ri].offer,
                                offer_cseq: state.rounds[ri].offer_cseq,
                                bound: state.rounds[ri].bound.get(&dialog).copied(),
                            });
                        }
                        if !has_doc {
                            return;
                        }
                        if binds(*status, msg) {
                            match state.rounds[ri].bound.get(&dialog).copied() {
                                // The dialog's answer is stated; a second
                                // binding description on it is its own occasion.
                                Some(first) if sent => {
                                    let offer = state.rounds[ri].offer;
                                    let offer_cseq = state.rounds[ri].offer_cseq;
                                    self.re_answers.push(ReAnswer {
                                        msg: mi,
                                        src: msg.src.as_str(),
                                        dst: msg.dst.as_str(),
                                        offer,
                                        offer_cseq,
                                        first,
                                    });
                                }
                                Some(_) => {}
                                None => {
                                    state.rounds[ri].bound.insert(dialog, mi);
                                }
                            }
                        }
                        if state.rounds[ri].answered.contains_key(&dialog) {
                            return;
                        }
                        state.rounds[ri].answered.insert(dialog, mi);
                        if !sent {
                            return; // the answerer's occasion, on the answerer's slot
                        }
                        let offer = state.rounds[ri].offer;
                        let offer_cseq = state.rounds[ri].offer_cseq;
                        self.answers.push(Answered {
                            msg: mi,
                            src: msg.src.as_str(),
                            dst: msg.dst.as_str(),
                            offer,
                            offer_cseq,
                        });
                    }
                    None => {
                        // No offer on this transaction: a 2xx to an INVITE is
                        // the delayed offer, answered in the ACK.
                        if !has_doc || !msg.cseq_method.eq_ignore_ascii_case("INVITE") {
                            return;
                        }
                        let slot = (msg.cseq, request_sent_by_agent, dialog);
                        if *status < 200 {
                            if binds(*status, msg) {
                                state.offered_reliably.insert(slot);
                                Reading::note_reliable_offer(state, mi, msg, slot);
                            }
                            return;
                        }
                        if let Some(offer) = Reading::answered_reliable_offer(state, &slot) {
                            if sent {
                                self.re_answers.push(ReAnswer {
                                    msg: mi,
                                    src: msg.src.as_str(),
                                    dst: msg.dst.as_str(),
                                    offer,
                                    offer_cseq: msg.cseq,
                                    first: offer,
                                });
                            }
                            return;
                        }
                        if state.delayed_at.contains_key(&slot) {
                            return;
                        }
                        self.note_offer(state, mi, msg, sent);
                        state.delayed_at.insert(slot, state.rounds.len());
                        state.rounds.push(Round {
                            offer: mi,
                            offer_cseq: msg.cseq,
                            offer_sent: sent,
                            offer_dialog: dialog,
                            session: true,
                            answered: BTreeMap::new(),
                            bound: BTreeMap::new(),
                            rejected: false,
                            silent_since: None,
                            offer_txn: None,
                        });
                    }
                }
            }
        }
    }

    /// Record a reliable provisional's offer (RFC 3262 §5): the first reliable
    /// provisional carrying a description on `slot`'s early dialog, to an
    /// INVITE this agent saw carry none. Where the vantage never carried the
    /// INVITE, or carried no body bytes for it, the provisional's description
    /// may be an answer, and it is recorded as no offer.
    fn note_reliable_offer(
        state: &mut AgentState<'a>,
        mi: usize,
        msg: &Msg,
        slot: (u32, bool, Dialog<'a>),
    ) {
        let (cseq, invite_sent, dialog) = slot;
        let offerless = [dialog, Dialog::default()]
            .iter()
            .any(|&d| state.offerless_invites.contains(&(cseq, invite_sent, d)));
        if !offerless || state.reliable_offer_at.contains_key(&slot) {
            return;
        }
        let Some(rseq) = msg.head.as_deref().and_then(sniff::rseq_of) else { return };
        state.reliable_offer_at.insert(slot, ReliableOffer { rseq, offer: mi, answered_by: None });
    }

    /// The view index of the reliable provisional whose offer a PRACK answered
    /// on `slot`'s early dialog, `None` where no PRACK did. A later response to
    /// that INVITE offers nothing (RFC 3261 §13.2.1): its 2xx's description
    /// opens no delayed offer, and it is a second description on that dialog
    /// after the sender's first, the provisional's.
    fn answered_reliable_offer(
        state: &AgentState<'a>,
        slot: &(u32, bool, Dialog<'a>),
    ) -> Option<usize> {
        state
            .reliable_offer_at
            .get(slot)
            .filter(|offer| offer.answered_by.is_some())
            .map(|o| o.offer)
    }

    /// Answer a reliable provisional's offer with the PRACK `msg` (RFC 3262
    /// §5): its `RAck` names that provisional's `RSeq` and the INVITE's CSeq,
    /// on the provisional's dialog, and the offer awaits its answer. The
    /// PRACK's sender answers. Where the INVITE's 2xx restated the offer
    /// first, the PRACK answers it there too: that 2xx offered nothing new. A
    /// copy of the answering PRACK the view left unmarked answers nothing
    /// again. `false` where `msg` answers no such offer, and its description
    /// is an offer of its own.
    fn answer_in_prack(
        &mut self,
        state: &mut AgentState<'a>,
        mi: usize,
        msg: &'a Msg,
        sent: bool,
        dialog: Dialog<'a>,
    ) -> bool {
        let Some(head) = msg.head.as_deref() else { return false };
        let (Some(rseq), Some(cseq)) = (sniff::rack_rseq(head), sniff::rack_cseq(head)) else {
            return false;
        };
        let Some(offer) = state.reliable_offer_at.get_mut(&(cseq, sent, dialog)) else {
            return false;
        };
        if offer.rseq != rseq {
            return false;
        }
        match offer.answered_by {
            Some(prack) => return prack == msg.cseq,
            None => offer.answered_by = Some(msg.cseq),
        }
        if let Some(&ri) = state.delayed_at.get(&(cseq, sent, dialog)) {
            state.rounds[ri].answered.insert(dialog, mi);
            state.rounds[ri].bound.insert(dialog, mi);
        }
        if sent {
            self.answers.push(Answered {
                msg: mi,
                src: msg.src.as_str(),
                dst: msg.dst.as_str(),
                offer: offer.offer,
                offer_cseq: cseq,
            });
        }
        true
    }

    /// The ACK half of [`Self::absorb`]: the delayed-offer answer it carries,
    /// and the round it acknowledges as the sender saw it.
    fn absorb_ack(
        &mut self,
        state: &mut AgentState<'a>,
        mi: usize,
        msg: &'a Msg,
        sent: bool,
        dialog: Dialog<'a>,
        has_doc: bool,
    ) {
        // An ACK rides the INVITE transaction, and the agent that sent
        // the ACK is the one that sent that INVITE.
        let round = RoundKey::lookup(&state.round_at, msg.cseq, "INVITE", sent, dialog)
            .map(|i| &state.rounds[i]);
        let slot = (msg.cseq, sent, dialog);
        if sent && !state.offered_reliably.contains(&slot) {
            if let Some(ri) = state.delayed_at.get(&slot) {
                self.delayed_acks.push(DelayedAck {
                    msg: mi,
                    src: msg.src.as_str(),
                    dst: msg.dst.as_str(),
                    cseq: msg.cseq,
                    offer: state.rounds[*ri].offer,
                    answered: has_doc,
                    body_known: msg.body.is_some(),
                });
            }
        }
        let outcome = match (round, msg.body.is_some(), has_doc) {
            (_, false, _) => AckRound::BodyUnknown,
            (_, true, false) => AckRound::NoDescription,
            (Some(r), true, true) => match r.answered.get(&dialog) {
                Some(answer) => AckRound::Closed { offer: r.offer, answer: *answer },
                None => AckRound::Open,
            },
            (None, true, true) => {
                // §13.2.1 delayed offer: the 2xx carried it and this ACK
                // carries the answer, which is the round's second half,
                // not a third description.
                let delayed = state.delayed_at.remove(&(msg.cseq, sent, dialog));
                let pracked = |ri: usize| state.rounds[ri].answered.get(&dialog).copied();
                match delayed.map(|ri| (ri, pracked(ri))) {
                    Some((ri, Some(answer))) => {
                        AckRound::Closed { offer: state.rounds[ri].offer, answer }
                    }
                    Some((ri, None)) => {
                        state.rounds[ri].answered.insert(dialog, mi);
                        state.rounds[ri].bound.insert(dialog, mi);
                        if sent {
                            let offer = state.rounds[ri].offer;
                            let offer_cseq = state.rounds[ri].offer_cseq;
                            self.answers.push(Answered {
                                msg: mi,
                                src: msg.src.as_str(),
                                dst: msg.dst.as_str(),
                                offer,
                                offer_cseq,
                            });
                        }
                        AckRound::Open
                    }
                    None => AckRound::RoundUnknown,
                }
            }
        };
        if !sent {
            return; // the ACK's sender owns the occasion, on its own slot
        }
        self.acks.push(AckSighting {
            msg: mi,
            src: msg.src.as_str(),
            dst: msg.dst.as_str(),
            cseq: msg.cseq,
            round: outcome,
        });
    }
}

/// The copies of reliable provisionals a reading has taken: sender, the
/// provisional and its body.
type ReliableCopies<'a> = BTreeSet<(&'a str, ProvisionalId<'a>, &'a [u8])>;

/// Whether `msg` is anything but a reliable provisional whose `RSeq` and body
/// its sender already sent on that transaction and dialog. Such a copy is that
/// provisional re-sent, which its taker discards (RFC 3262 §4): it states no
/// new act, even where the live view leaves it unmarked (ADR-0072).
fn first_copy_of_reliable<'a>(sent: &mut ReliableCopies<'a>, msg: &'a Msg) -> bool {
    let Kind::Response { status } = msg.kind else { return true };
    let rseq = (101..200)
        .contains(&status)
        .then(|| msg.head.as_deref().and_then(sniff::rseq_of))
        .flatten();
    let Some(rseq) = rseq else { return true };
    let tag = |t: &'a Option<String>| t.as_deref().unwrap_or_default();
    let side = DialogSide::new(&msg.call_id, tag(&msg.from_tag), tag(&msg.to_tag));
    let provisional = ProvisionalId { side, cseq: msg.cseq, rseq };
    sent.insert((msg.src.as_str(), provisional, msg.body.as_deref().unwrap_or_default()))
}
