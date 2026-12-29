//! What one agent's walk keeps for the UPDATE rules (RFC 3311 §5): the
//! dialog-creating INVITE and how far each early dialog's offer/answer went
//! through reliable provisionals, and the UPDATEs it took and still owes a
//! final.

use std::collections::{BTreeMap, BTreeSet};

use sip_message::sniff;

use crate::wire::{Kind, Msg};

use super::reading::{binds, Reading};
use super::records::{AgentState, Dialog, RoundKey};

/// The dialog-creating INVITE as one agent saw it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Initial {
    pub(super) cseq: u32,
    /// The agent sent it: it is the caller.
    pub(super) sent: bool,
    /// It carried an offer; `None` where the vantage carried no body bytes.
    pub(super) offer: Option<bool>,
}

/// One agent's UPDATE state on one call.
#[derive(Debug, Default)]
pub(super) struct UpdateFaces<'a> {
    pub(super) initial: Option<Initial>,
    /// The dialogs a 2xx to an INVITE confirmed at this agent.
    pub(super) confirmed: BTreeSet<Dialog<'a>>,
    /// A final, on any dialog, ended the dialog-creating INVITE at this agent:
    /// an early dialog of another fork lingers past it, out of §5.1's reach.
    pub(super) ended: bool,
    /// Per early dialog, the `RSeq` of the first reliable provisional this
    /// agent sent carrying the answer to the INVITE's offer.
    pub(super) reliable_answer: BTreeMap<Dialog<'a>, u64>,
    /// The PRACKs this agent took to the dialog-creating INVITE: dialog and
    /// the `RSeq` each names.
    pub(super) pracks_taken: BTreeSet<(Dialog<'a>, u64)>,
    /// The UPDATEs this agent took and has sent no final to, by dialog and
    /// CSeq: the index of their [`UpdateTake`] in [`Reading::update_takes`].
    pub(super) open_takes: BTreeMap<(Dialog<'a>, u32), usize>,
    /// The UPDATEs this agent sent a final to, by dialog and CSeq: sending it
    /// answered the request, delivered or not, and a copy arriving later is
    /// that request again, no new take.
    pub(super) answered_takes: BTreeSet<(Dialog<'a>, u32)>,
    /// The highest CSeq of the requests this agent took, by dialog.
    pub(super) highest_taken: BTreeMap<Dialog<'a>, u32>,
}

/// Where an early UPDATE offer stood against RFC 3311 §5.1 when it left.
#[derive(Debug, Clone, Copy)]
pub(super) enum Readiness {
    Ready,
    /// The sender's side, and the step §5.1 still waited for.
    Unready {
        caller: bool,
        missing: &'static str,
    },
    Undecidable(&'static str),
}

/// One UPDATE carrying an offer an agent sent in an early dialog.
#[derive(Debug)]
pub(super) struct EarlyOffer<'a> {
    pub(super) msg: usize,
    pub(super) src: &'a str,
    pub(super) dst: &'a str,
    pub(super) cseq: u32,
    pub(super) initial: Option<usize>,
    pub(super) readiness: Readiness,
}

/// One UPDATE an agent took, with what was pending at it when it arrived.
#[derive(Debug)]
pub(super) struct UpdateTake {
    pub(super) msg: usize,
    /// It carried an offer.
    pub(super) offer: bool,
    /// An earlier UPDATE the agent took on the dialog and owed a final.
    pub(super) prior_update: Option<usize>,
    /// The agent's own offer on the dialog with no binding answer.
    pub(super) own_offer: Option<usize>,
    /// An offer the agent took on the dialog and had not answered.
    pub(super) taken_offer: Option<usize>,
    /// The agent had taken a request of a higher CSeq on the dialog: this one
    /// is out of order and draws 500 whatever is pending (RFC 3261 §12.2.2).
    pub(super) out_of_order: bool,
}

/// What was pending at an UPDATE's arrival and still was when the UAS sent
/// its final: a UAS that settled the pending exchange first answers the
/// UPDATE against a quiet dialog.
#[derive(Debug, Clone, Copy)]
pub(super) struct StillPending {
    pub(super) prior_update: Option<usize>,
    pub(super) own_offer: Option<usize>,
    pub(super) taken_offer: Option<usize>,
}

/// One final an agent sent to an UPDATE offer it took.
#[derive(Debug)]
pub(super) struct UpdateFinal<'a> {
    pub(super) msg: usize,
    pub(super) src: &'a str,
    pub(super) dst: &'a str,
    pub(super) cseq: u32,
    pub(super) status: u16,
    pub(super) take: usize,
    pub(super) still_pending: StillPending,
}

impl<'a> Reading<'a> {
    /// Feed `msg` to the agent's UPDATE state, before the round walk sees it.
    pub(super) fn watch_update(
        &mut self,
        state: &mut AgentState<'a>,
        mi: usize,
        msg: &'a Msg,
        sent: bool,
        dialog: Dialog<'a>,
        has_doc: bool,
    ) {
        if !sent && msg.status().is_none() {
            let highest = state.update.highest_taken.entry(dialog).or_default();
            *highest = msg.cseq.max(*highest);
        }
        match &msg.kind {
            Kind::Request { method } if method.eq_ignore_ascii_case("INVITE") => {
                if dialog.is_none() {
                    let offer = msg.body.is_some().then_some(has_doc);
                    state.update.initial = Some(Initial { cseq: msg.cseq, sent, offer });
                    state.update.ended = false;
                }
            }
            Kind::Request { method } if method.eq_ignore_ascii_case("PRACK") => {
                let head = msg.head.as_deref();
                let rack = head.and_then(|h| Some((sniff::rack_rseq(h)?, sniff::rack_cseq(h)?)));
                let initial = state.update.initial.map(|i| i.cseq);
                if let Some((rseq, _)) = rack.filter(|r| !sent && Some(r.1) == initial) {
                    state.update.pracks_taken.insert((dialog, rseq));
                }
            }
            Kind::Request { method } if method.eq_ignore_ascii_case("UPDATE") => {
                if sent && has_doc {
                    self.note_early_offer(state, mi, msg, dialog);
                } else if !sent {
                    self.note_update_take(state, mi, msg.cseq, dialog, has_doc);
                }
            }
            Kind::Request { .. } => {}
            Kind::Response { status } => self.watch_response(state, mi, msg, *status, sent, dialog),
        }
    }

    fn watch_response(
        &mut self,
        state: &mut AgentState<'a>,
        mi: usize,
        msg: &'a Msg,
        status: u16,
        sent: bool,
        dialog: Dialog<'a>,
    ) {
        let faces = &mut state.update;
        if msg.cseq_method.eq_ignore_ascii_case("INVITE") {
            let initial = faces.initial.filter(|i| i.cseq == msg.cseq);
            if status >= 200 {
                faces.ended |= initial.is_some();
            }
            match status {
                200..=299 => {
                    faces.confirmed.insert(dialog);
                }
                101..=199 => {
                    let answers = initial.is_some_and(|i| !i.sent && i.offer == Some(true));
                    let rseq = msg.head.as_deref().and_then(sniff::rseq_of);
                    if let Some(rseq) = rseq.filter(|_| sent && answers && msg.sdp().is_some()) {
                        if binds(status, msg) {
                            faces.reliable_answer.entry(dialog).or_insert(rseq);
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        if !sent || status < 200 || !msg.cseq_method.eq_ignore_ascii_case("UPDATE") {
            return;
        }
        faces.answered_takes.insert((dialog, msg.cseq));
        let Some(take) = faces.open_takes.remove(&(dialog, msg.cseq)) else { return };
        if !self.update_takes[take].offer {
            return;
        }
        let t = &self.update_takes[take];
        let open_takes = &state.update.open_takes;
        let still_pending = StillPending {
            prior_update: t
                .prior_update
                .filter(|p| open_takes.values().any(|&o| self.update_takes[o].msg == *p)),
            own_offer: t.own_offer.filter(|&o| offer_still_open(state, dialog, o)),
            taken_offer: t.taken_offer.filter(|&o| offer_still_open(state, dialog, o)),
        };
        self.update_finals.push(UpdateFinal {
            msg: mi,
            src: msg.src.as_str(),
            dst: msg.dst.as_str(),
            cseq: msg.cseq,
            status,
            take,
            still_pending,
        });
    }

    /// Record the agent's early UPDATE offer with how far §5.1 had gone on its
    /// dialog. An offer on a dialog a 2xx confirmed, or after a final ended
    /// the dialog-creating INVITE, is no early offer; nor is an UPDATE the
    /// agent took and passes on as a hop.
    fn note_early_offer(
        &mut self,
        state: &AgentState<'a>,
        mi: usize,
        msg: &'a Msg,
        dialog: Dialog<'a>,
    ) {
        let faces = &state.update;
        let passes_on = faces.open_takes.contains_key(&(dialog, msg.cseq));
        if faces.confirmed.contains(&dialog) || faces.ended || passes_on {
            return;
        }
        let initial_msg = faces.initial.and_then(|i| {
            RoundKey::lookup(&state.round_at, i.cseq, "INVITE", i.sent, None)
                .map(|ri| state.rounds[ri].offer)
        });
        self.early_offers.push(EarlyOffer {
            msg: mi,
            src: msg.src.as_str(),
            dst: msg.dst.as_str(),
            cseq: msg.cseq,
            initial: initial_msg,
            readiness: readiness(state, dialog),
        });
    }

    /// Record an UPDATE the agent took, unless it already sent its final to
    /// that request.
    fn note_update_take(
        &mut self,
        state: &mut AgentState<'a>,
        mi: usize,
        cseq: u32,
        dialog: Dialog<'a>,
        offer: bool,
    ) {
        if state.update.answered_takes.contains(&(dialog, cseq)) {
            return;
        }
        let prior = state.update.open_takes.iter().find(|((d, c), _)| *d == dialog && *c != cseq);
        let prior_update = prior.map(|(_, &t)| self.update_takes[t].msg);
        let take = UpdateTake {
            msg: mi,
            offer,
            prior_update,
            own_offer: offer.then(|| own_offer_open(state, dialog)).flatten(),
            taken_offer: offer.then(|| taken_offer_open(state, dialog)).flatten(),
            out_of_order: state.update.highest_taken.get(&dialog).is_some_and(|&h| h > cseq),
        };
        state.update.open_takes.entry((dialog, cseq)).or_insert(self.update_takes.len());
        self.update_takes.push(take);
    }
}

/// How far RFC 3311 §5.1 had gone on `dialog` for the agent: the caller once
/// a reliable provisional brought the answer to her offer, or her PRACK
/// answered its offer; the callee once the PRACK of its reliable answer came
/// back, or the PRACK answered its reliable offer.
fn readiness(state: &AgentState<'_>, dialog: Dialog<'_>) -> Readiness {
    let faces = &state.update;
    let Some(initial) = faces.initial else {
        return Readiness::Undecidable("the dialog-creating INVITE is not at this vantage");
    };
    let Some(offer) = initial.offer else {
        return Readiness::Undecidable(
            "the vantage carried no body for the dialog-creating INVITE",
        );
    };
    let caller = initial.sent;
    let prack_answered = || {
        state
            .reliable_offer_at
            .get(&(initial.cseq, caller, dialog))
            .is_some_and(|o| o.answered_by.is_some())
    };
    let missing = match (caller, offer) {
        (true, true) => {
            let round = RoundKey::lookup(&state.round_at, initial.cseq, "INVITE", true, None);
            let bound = round.is_some_and(|ri| state.rounds[ri].bound.contains_key(&dialog));
            (!bound).then_some("a reliable provisional carrying the answer")
        }
        (false, true) => match faces.reliable_answer.get(&dialog) {
            None => Some("its reliable provisional carrying the answer"),
            Some(rseq) if !faces.pracks_taken.contains(&(dialog, *rseq)) => {
                Some("the PRACK of its reliable provisional carrying the answer")
            }
            Some(_) => None,
        },
        (true, false) => {
            (!prack_answered()).then_some("her answer in the PRACK of a reliable offer")
        }
        (false, false) => {
            (!prack_answered()).then_some("the answer in the PRACK of its reliable offer")
        }
    };
    match missing {
        None => Readiness::Ready,
        Some(missing) => Readiness::Unready { caller, missing },
    }
}

/// The agent's own session offer on `dialog` that no binding answer closed
/// there ([`Round::bound`](super::records::Round::bound)), and that was not
/// refused.
fn own_offer_open(state: &AgentState<'_>, dialog: Dialog<'_>) -> Option<usize> {
    session_offer_open(state, dialog, true).or_else(|| reliable_offer_open(state, dialog, false))
}

/// The session offer the agent took on `dialog` and has neither answered with
/// a binding description nor refused.
fn taken_offer_open(state: &AgentState<'_>, dialog: Dialog<'_>) -> Option<usize> {
    session_offer_open(state, dialog, false).or_else(|| reliable_offer_open(state, dialog, true))
}

/// The latest round on `dialog` the agent sent (`sent`) or took whose session
/// offer awaits its binding answer there, unrefused.
fn session_offer_open(state: &AgentState<'_>, dialog: Dialog<'_>, sent: bool) -> Option<usize> {
    let mut rounds = state.rounds.iter().rev().filter(|r| r.offer_sent == sent && r.session);
    let round = rounds.find(|r| {
        (r.offer_dialog.is_none() || r.offer_dialog == dialog)
            && !r.rejected
            && !r.bound.contains_key(&dialog)
    });
    round.map(|r| r.offer)
}

/// Whether the offer at `offer` still awaits its binding answer on `dialog`,
/// unrefused.
fn offer_still_open(state: &AgentState<'_>, dialog: Dialog<'_>, offer: usize) -> bool {
    match state.rounds.iter().find(|r| r.offer == offer) {
        Some(r) => !r.rejected && !r.bound.contains_key(&dialog),
        None => {
            state.reliable_offer_at.values().any(|o| o.offer == offer && o.answered_by.is_none())
        }
    }
}

/// A reliable provisional's offer on `dialog` its PRACK has not answered:
/// one the agent took when `taken`, else one it sent.
fn reliable_offer_open(state: &AgentState<'_>, dialog: Dialog<'_>, taken: bool) -> Option<usize> {
    let cseq = state.update.initial?.cseq;
    let offer = state.reliable_offer_at.get(&(cseq, taken, dialog))?;
    offer.answered_by.is_none().then_some(offer.offer)
}
