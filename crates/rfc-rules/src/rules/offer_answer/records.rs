//! The rows the family's reading collects, and the per-agent state it keeps.

use std::collections::{BTreeMap, BTreeSet};

use sip_message::exchange::DialogId;

use super::super::branch::BranchName;
use super::super::T1_64_US;
use super::stream::SessionStreams;
use super::update_faces::UpdateFaces;
use crate::wire::Msg;

/// The dialog a message rides ([`dialog_of`](super::stream::dialog_of)),
/// `None` on a request that creates its dialog: each dialog numbers its own
/// requests (RFC 3261 §12.2.1.1), so two forks' dialogs may each carry a
/// request of one CSeq, whichever side sends it.
pub(super) type Dialog<'a> = Option<DialogId<'a>>;

/// One agent's offer/answer state on one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct AgentKey<'a> {
    /// The user agent whose state this is ([`Parties`](crate::rules::correlation::Parties)):
    /// a party sending from one socket and listening on another is one agent.
    pub(super) agent: &'a str,
    pub(super) call_id: &'a str,
}

/// The transaction an offer rode, as ONE agent sees it: the CSeq number, the
/// method, whether THIS agent sent the request that carried it, and the
/// request's dialog.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RoundKey<'a> {
    pub(super) cseq: u32,
    /// The method, ASCII-uppercased — the wire may spell it either way.
    pub(super) method: String,
    pub(super) request_sent_by_agent: bool,
    pub(super) dialog: Dialog<'a>,
}

impl<'a> RoundKey<'a> {
    /// The key of the round a response or ACK on `dialog` closes: the
    /// round of its own dialog, else of the request that created it.
    pub(super) fn lookup(
        rounds: &BTreeMap<RoundKey<'a>, usize>,
        cseq: u32,
        method: &str,
        request_sent_by_agent: bool,
        dialog: Dialog<'a>,
    ) -> Option<usize> {
        let key = |dialog| RoundKey {
            cseq,
            method: method.to_ascii_uppercase(),
            request_sent_by_agent,
            dialog,
        };
        rounds.get(&key(dialog)).or_else(|| rounds.get(&key(Dialog::default()))).copied()
    }
}

/// One offer/answer round as one agent drove it.
#[derive(Debug)]
pub(super) struct Round<'a> {
    /// Index into the view's `msgs` of the description that opened the round.
    pub(super) offer: usize,
    /// The CSeq number of the transaction that offer rode.
    pub(super) offer_cseq: u32,
    /// The agent SENT the description that opened this round, rather than
    /// taking it — the round is an offer of ITS OWN. Read by
    /// [`NoNewOfferWhileOfferPending`](super::NoNewOfferWhileOfferPending),
    /// which §5 charges only for overtaking the agent's own pending offer.
    pub(super) offer_sent: bool,
    /// The dialog the offer's own message rode, empty on an INITIAL request,
    /// which every dialog its forks open answers. An in-dialog round belongs
    /// to the one dialog it rode.
    pub(super) offer_dialog: Dialog<'a>,
    /// The description rode an INVITE, UPDATE or PRACK, or a response to an
    /// INVITE: a session offer (RFC 3311 §5), not the application body of
    /// another method such as INFO.
    pub(super) session: bool,
    /// Per dialog (two forks' dialogs told apart): the index into the view's
    /// `msgs` of the description that closed the round there.
    pub(super) answered: BTreeMap<Dialog<'a>, usize>,
    /// Per early dialog: the index into the view's `msgs` of the description
    /// that stated the BINDING answer there — a final, a reliable provisional
    /// (§13.2.1, RFC 3262 §5), or the ACK answering a delayed offer. An
    /// unreliable provisional's description is early media the peer may
    /// re-latch on and binds nothing, so it never enters here. Read by
    /// [`SecondAnswerRepeatsTheFirst`](super::SecondAnswerRepeatsTheFirst) and
    /// the UPDATE rules.
    pub(super) bound: BTreeMap<Dialog<'a>, usize>,
    /// A failure final ended the offer's transaction: the offer is rejected
    /// and awaits no answer (RFC 3264 §4). On an offer the agent took, the
    /// failure final is its own.
    pub(super) rejected: bool,
    /// When the request carrying the offer left, while no response to it was
    /// seen: `None` once one was, and on an offer a response carried.
    pub(super) silent_since: Option<u64>,
    /// The top-Via branch and CSeq method of the request that carried the
    /// offer: they name its transaction where a response states no To-tag.
    /// `None` on an offer a response carried.
    pub(super) offer_txn: Option<(BranchName<'a>, &'a str)>,
}

/// The top-Via branch and CSeq method naming `msg`'s transaction (RFC 3261
/// §17.1.3), `None` where this vantage carried no branch.
pub(super) fn txn_of(msg: &Msg) -> Option<(BranchName<'_>, &str)> {
    Some((BranchName(msg.via_branch.as_deref()?), msg.cseq_method.as_str()))
}

impl Round<'_> {
    /// Whether the agent's own offer drew no response at all for 64·T1 by
    /// `at_us`: its transaction timed out, which its sender takes as a 408 (RFC
    /// 3261 §8.1.3.1, §17.1.1.2, §17.1.2.2).
    pub(super) fn timed_out(&self, at_us: u64) -> bool {
        self.offer_sent && self.silent_since.is_some_and(|sent| at_us >= sent + T1_64_US)
    }

    /// Whether `response`, `sent` by the agent or taken by it, answers the
    /// request that carried the offer, by its transaction (RFC 3261 §17.1.3).
    pub(super) fn answered_by(&self, response: &Msg, sent: bool) -> bool {
        self.offer_sent != sent
            && self.offer_cseq == response.cseq
            && self.offer_txn.is_some()
            && self.offer_txn == txn_of(response)
    }

    /// Whether the offer was refused: a failure final ended its transaction
    /// on its own dialog (or on a fork of the request that created it) and no
    /// dialog answered it.
    pub(super) fn refused(&self) -> bool {
        self.rejected && self.answered.is_empty()
    }
}

/// What the vantage can say about the round an ACK acknowledges.
#[derive(Debug, Clone, Copy)]
pub(super) enum AckRound {
    /// The vantage carried no body bytes for the ACK.
    BodyUnknown,
    /// The ACK carried no session description.
    NoDescription,
    /// The round already had both halves when the ACK went out.
    Closed { offer: usize, answer: usize },
    /// The round was still open — the ACK's description has a place in it.
    Open,
    /// The vantage never carried the round the ACK rides.
    RoundUnknown,
}

/// One ACK an agent sent, with the round it acknowledges.
#[derive(Debug)]
pub(super) struct AckSighting<'a> {
    /// Index into the view's `msgs`.
    pub(super) msg: usize,
    pub(super) src: &'a str,
    pub(super) dst: &'a str,
    pub(super) cseq: u32,
    pub(super) round: AckRound,
}

/// One ACK an agent sent on a delayed-offer round (§13.2.1: the 2xx carried
/// the offer), whether or not it carried the answer.
#[derive(Debug)]
pub(super) struct DelayedAck<'a> {
    /// Index into the view's `msgs` of the ACK.
    pub(super) msg: usize,
    pub(super) src: &'a str,
    pub(super) dst: &'a str,
    pub(super) cseq: u32,
    /// Index into the view's `msgs` of the 2xx that carried the offer.
    pub(super) offer: usize,
    /// The ACK carried a description: the answer.
    pub(super) answered: bool,
    /// The vantage carried the ACK's body bytes, so its absence is a fact.
    pub(super) body_known: bool,
}

/// One round an agent CLOSED with a description of its own.
#[derive(Debug)]
pub(super) struct Answered<'a> {
    /// Index into the view's `msgs` of the closing description.
    pub(super) msg: usize,
    pub(super) src: &'a str,
    pub(super) dst: &'a str,
    /// Index into the view's `msgs` of the description that opened the round.
    pub(super) offer: usize,
    /// The CSeq number of the transaction the OFFER rode: the INVITE's, where
    /// a reliable provisional carried it.
    pub(super) offer_cseq: u32,
}

/// One non-failure FINAL an agent sent on a round it took an offer for — the
/// last message §13.2.1 admits that round's answer in.
#[derive(Debug)]
pub(super) struct AnswerDue<'a> {
    /// Index into the view's `msgs` of the final.
    pub(super) msg: usize,
    pub(super) src: &'a str,
    pub(super) dst: &'a str,
    pub(super) status: u16,
    /// Index into the view's `msgs` of the description that opened the round.
    pub(super) offer: usize,
    /// The CSeq number of the transaction the OFFER rode.
    pub(super) offer_cseq: u32,
    /// Index into the view's `msgs` of the BINDING answer already on this
    /// dialog when the final went out — `None` where the final is the round's
    /// last occasion to state one.
    pub(super) bound: Option<usize>,
}

/// One BINDING description an agent sent onto a dialog whose INVITE exchange
/// it had ALREADY stated its side of there — a second answer, or a 2xx
/// description after its reliable provisional's offer was answered in a PRACK
/// (a second offer in a response to the INVITE). The peer ignores it (§13.2.1).
#[derive(Debug)]
pub(super) struct ReAnswer<'a> {
    /// Index into the view's `msgs` of the second description.
    pub(super) msg: usize,
    pub(super) src: &'a str,
    pub(super) dst: &'a str,
    /// Index into the view's `msgs` of the description that opened the round:
    /// the reliable provisional, where it carried the offer.
    pub(super) offer: usize,
    /// The CSeq number of the transaction the OFFER rode.
    pub(super) offer_cseq: u32,
    /// Index into the view's `msgs` of the agent's first binding description on
    /// this dialog — the one the peer is acting on: the answer that closed the
    /// round, or the reliable provisional's offer.
    pub(super) first: usize,
}

/// One description an agent SENT that OPENED a round of its own, with the state
/// of its own rounds AT THAT MOMENT — not at the end of the walk.
#[derive(Debug)]
pub(super) struct OfferStep<'a> {
    /// Index into the view's `msgs`.
    pub(super) msg: usize,
    pub(super) src: &'a str,
    pub(super) dst: &'a str,
    pub(super) cseq: u32,
    /// Index into the view's `msgs` of the agent's own most recent offer that
    /// had drawn no answer yet when this one went out, else of an offer it
    /// took and had not answered (RFC 3311 §5.1) — `None` where none was
    /// outstanding.
    pub(super) pending: Option<usize>,
    /// The CSeq number of that pending offer's transaction.
    pub(super) pending_cseq: u32,
    /// The pending offer is one the agent took, not its own.
    pub(super) pending_taken: bool,
    /// No response to the request carrying the pending offer was seen.
    pub(super) pending_silent: bool,
}

/// One description an agent SENT, against the one it sent before on that
/// session stream.
#[derive(Debug)]
pub(super) struct OriginStep<'a> {
    /// Index into the view's `msgs`.
    pub(super) msg: usize,
    pub(super) src: &'a str,
    pub(super) dst: &'a str,
    pub(super) cseq: u32,
    /// Index into the view's `msgs` of the agent's previous description with a
    /// readable `o=` line on that session stream — its predecessor.
    pub(super) prior: usize,
}

/// An offer a reliable provisional carried to an INVITE that carried none, on
/// one early dialog: the PRACK naming its `RSeq` and the INVITE's CSeq there
/// answers it (RFC 3262 §5). It is no round of [`AgentState::rounds`], so
/// [`NoNewOfferWhileOfferPending`](super::NoNewOfferWhileOfferPending) neither
/// judges it nor holds it pending. Once answered, the INVITE's 2xx description
/// on that dialog opens no delayed offer (RFC 3261 §13.2.1): it is a
/// [`ReAnswer`] of the provisional.
#[derive(Debug)]
pub(super) struct ReliableOffer {
    pub(super) rseq: u64,
    /// Index into the view's `msgs` of the provisional.
    pub(super) offer: usize,
    /// The CSeq number of the PRACK that answered it: another copy of that
    /// PRACK states no new act.
    pub(super) answered_by: Option<u32>,
}

/// One agent's running state through the walk.
#[derive(Default)]
pub(super) struct AgentState<'a> {
    pub(super) rounds: Vec<Round<'a>>,
    /// Round index by the transaction that carried the offer.
    pub(super) round_at: BTreeMap<RoundKey<'a>, usize>,
    /// Round index of a DELAYED offer, keyed by the INVITE CSeq, whether this
    /// agent sent that INVITE, and the dialog the 2xx presented.
    pub(super) delayed_at: BTreeMap<(u32, bool, Dialog<'a>), usize>,
    /// The same keys where a reliable provisional carried the offer first (RFC
    /// 3262 §5): its round closed by PRACK, so the 2xx's description is no
    /// offer the ACK owes an answer to.
    pub(super) offered_reliably: BTreeSet<(u32, bool, Dialog<'a>)>,
    /// The INVITEs this agent saw carry no description, their body bytes
    /// recorded: CSeq, whether this agent sent it, and its dialog (`None` on
    /// an initial INVITE).
    pub(super) offerless_invites: BTreeSet<(u32, bool, Dialog<'a>)>,
    /// Keyed like `delayed_at`: the offer the first reliable provisional
    /// carrying a description made to an offerless INVITE (RFC 3262 §5).
    pub(super) reliable_offer_at: BTreeMap<(u32, bool, Dialog<'a>), ReliableOffer>,
    /// The descriptions this agent SENT on this call, per dialog — the streams
    /// [`Reading::sent_streams`](super::reading::Reading::sent_streams) publishes.
    pub(super) streams: SessionStreams<'a>,
    /// What the UPDATE rules read (RFC 3311 §5).
    pub(super) update: UpdateFaces<'a>,
}
