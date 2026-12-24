//! The one pass over the wire every rule of the family reads.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use sip_message::header::{HeaderValue, RAck};
use sip_message::{sniff, SipStr};

use crate::rules::branch::BranchName;
use crate::rules::correlation::Parties;
use crate::rules::sides::Sides;
use crate::rules::SAME_INSTANT_US;

use crate::wire::{Kind, Msg, WireView};

use super::records::{
    Answer, Invite, ObligationKey, Prack, Rack, Reliable, Served, Trying, TxnKey,
};

/// (user agent, call, early dialog, INVITE CSeq number, `RSeq`): one PRACK
/// ledger's key.
type PrackKey<'a> = (&'a str, &'a str, &'a str, u32, u64);

/// What one view's messages say about the 100rel obligations on it.
///
/// **A party is its user agent on the call** ([`Parties`]): every socket its
/// transactions tie on that Call-ID, so a party that sends from one socket and
/// listens on another keeps one ledger, and each ledger is per call. The server
/// transactions (`served`, `answers`) stay keyed by the socket the request
/// reached (`Sides`), and every row keeps the real sockets a finding names.
#[derive(Debug, Default)]
pub(crate) struct Reading<'a> {
    /// Who acts as one user agent on each call.
    pub(super) parties: Rc<Parties<'a>>,
    /// (user agent, Call-ID, INVITE CSeq number) → the INVITE that agent SENT.
    pub(super) invite: BTreeMap<(&'a str, &'a str, u32), Invite>,
    /// (user agent, Call-ID, INVITE CSeq number) → when that agent SENT the
    /// INVITE: the per-call reading the obligation's hop test takes.
    pub(super) opened: BTreeMap<(&'a str, &'a str, u32), u64>,
    /// (Call-ID, From tag, INVITE CSeq number) → the first time that INVITE
    /// crossed any vantage of the view. An agent whose own emission is not
    /// that first one relayed an INVITE somebody else opened. The From tag
    /// keeps the two directions of one dialog apart: each side numbers its own
    /// CSeq space (RFC 3261 §12.2.1.1).
    pub(super) invite_first_us: BTreeMap<(&'a str, &'a str, u32), u64>,
    /// (socket, Call-ID) → when a dialog-creating INVITE first reached that
    /// socket on that call: what a B2BUA took before dialling a leg of its
    /// own ([`Reading::relayed_unpracked`]).
    invite_taken: BTreeMap<(&'a str, &'a str), u64>,
    /// The reliable provisionals taken, one entry per obligation.
    pub(super) owed: BTreeMap<ObligationKey<'a>, Reliable<'a>>,
    /// (user agent, Call-ID, To tag) → the reliable provisionals that agent
    /// SENT on that early dialog, in emission order.
    pub(super) emitted: BTreeMap<(&'a str, &'a str, &'a str), Vec<Reliable<'a>>>,
    /// (user agent, Call-ID, To tag) → the reliable provisionals that agent
    /// TOOK on that early dialog, in arrival order.
    pub(super) taken: BTreeMap<(&'a str, &'a str, &'a str), Vec<Reliable<'a>>>,
    /// (INVITE CSeq number, To tag, RSeq) → when some party on this view
    /// first PRACKed it.
    pub(super) acked_at: BTreeMap<(u32, &'a str, u64), u64>,
    /// Every PRACK the view carried, in observation order.
    pub(super) pracks: Vec<Prack<'a>>,
    /// (sender's user agent, Call-ID, INVITE CSeq number, To tag, RSeq) → the
    /// LAST time that agent SENT that provisional. A taker that sent it after
    /// taking it passed it on; a copy it only received again is the
    /// responder's retransmission, which forwards nothing.
    pub(super) propagated: BTreeMap<(&'a str, &'a str, u32, &'a str, u64), u64>,
    /// (user agent, Call-ID) that sent a PRACK whose `RAck` will not parse:
    /// every obligation of that agent on that call becomes undecidable.
    pub(super) unreadable_prack: BTreeSet<(&'a str, &'a str)>,
    /// (UAC's user agent, Call-ID, INVITE CSeq number) → when the INVITE's
    /// first final reached the UAC. A CANCEL ends nothing (RFC 3262 §4).
    pub(super) final_at: BTreeMap<(&'a str, &'a str, u32), u64>,
    /// The same key → the status of that first final.
    pub(super) final_status: BTreeMap<(&'a str, &'a str, u32), u16>,
    /// (UAC's user agent, Call-ID, INVITE CSeq number) → when that agent first
    /// SENT a CANCEL of the INVITE (RFC 3261 §9.1: the CANCEL's CSeq number is
    /// the INVITE's).
    pub(super) cancelled_at: BTreeMap<(&'a str, &'a str, u32), u64>,
    /// (UAC's user agent, Call-ID, INVITE CSeq number) → the top-Via branch
    /// of the first INVITE that agent SENT: where the ACK of a non-2xx final
    /// to it rides (RFC 3261 §17.1.1.3).
    invite_branch: BTreeMap<(&'a str, &'a str, u32), &'a str>,
    /// (user agent, Call-ID, top-Via branch) → the first ACK that agent SENT
    /// on that branch: its index in the view and when it left.
    acked_on: BTreeMap<(&'a str, &'a str, &'a str), (usize, u64)>,
    /// (UAC's user agent, Call-ID, dialog's To tag) → when the responder's BYE on that
    /// dialog first reached the UAC: before the INVITE's final, it ended the
    /// early dialog, and nothing rides it after (RFC 3261 §15.1.2).
    pub(super) byed_at: BTreeMap<(&'a str, &'a str, &'a str), u64>,
    /// (user agent, Call-ID, that agent's own tag on the dialog) → when a BYE
    /// on the dialog first left or reached that agent: a request it takes on
    /// the dialog afterwards names a dialog it ended (RFC 3261 §12.2.2).
    pub(super) bye_ended_at: BTreeMap<(&'a str, &'a str, &'a str), u64>,
    /// The last timestamp on this view's own stream: after it, an absence is
    /// the observation's rather than the wire's.
    pub(super) last_ts_us: u64,

    // ── the server-transaction half ────────────────────────────────────────
    /// (UAS, call, branch) → the FIRST request that endpoint took on the
    /// branch: the ACK or the CANCEL that rides an INVITE's branch where the
    /// view did not carry the INVITE. [`Reading::request_answered`] pairs it
    /// with a response.
    pub(super) served: BTreeMap<TxnKey<'a>, Served<'a>>,
    /// (UAS, call, branch) → the responses that endpoint SENT on the
    /// transaction, in emission order.
    pub(super) answers: BTreeMap<TxnKey<'a>, Vec<Answer<'a>>>,
    /// (user agent, call) → every `RSeq` that agent TOOK on a non-100
    /// provisional, reliable or not: what a PRACK arriving at it can name.
    pub(super) rseqs_taken: BTreeMap<(&'a str, &'a str), BTreeSet<u64>>,
    /// (user agent, call) → the `100 Trying`s that agent took carrying BOTH
    /// `Require: 100rel` and an `RSeq` — the 100rel §4 has a UAC ignore.
    pub(super) trying_100rel: BTreeMap<(&'a str, &'a str), Vec<Trying<'a>>>,
    /// (taker's user agent, call, early dialog, INVITE CSeq number, `RSeq`) →
    /// when that agent FIRST took a PRACK naming it. The To tag keeps forks apart:
    /// each numbers its own `RSeq`s.
    pracked_to: BTreeMap<PrackKey<'a>, u64>,
    /// The same, keyed by the PRACK sender's user agent: the PRACK goes to the early
    /// dialog's remote target, the UAS's Contact, which need not be the
    /// address the provisional came from (RFC 3262 §4).
    pracked_by: BTreeMap<PrackKey<'a>, u64>,
}

impl<'a> Reading<'a> {
    pub(crate) fn of(wire: &WireView<'a>) -> Self {
        let msgs = wire.msgs;
        let sides = wire.sides();
        let mut seen = Reading { parties: wire.parties().clone(), ..Reading::default() };
        for (mi, msg) in msgs.iter().enumerate() {
            seen.last_ts_us = seen.last_ts_us.max(msg.at_us);
            // A repeat is not a fresh ACT, but it is still a fact on the wire
            // ([`crate::wire`]): it RESTATES the request a transaction serves,
            // and a PRACK that is a repeat still MEETS what it acknowledges.
            // Only the occasion ledgers below skip it.
            seen.restated(mi, msg);
            if msg.repeat {
                continue;
            }
            seen.absorb(&sides, mi, msg);
        }
        seen
    }

    /// The facts a retransmission restates rather than re-enacts: the request
    /// each endpoint serves on a branch, and the PRACKs it has taken.
    ///
    /// Taking repeats here is load-bearing, not tidiness: where a vantage drops
    /// the first copy of a message and keeps the retransmission, that copy is
    /// marked a repeat and is the ONLY statement of the fact the view carries.
    fn restated(&mut self, mi: usize, msg: &'a Msg) {
        let Kind::Request { method } = &msg.kind else { return };
        let head = msg.head.as_deref();
        let call = msg.call_id.as_str();
        if let Some(branch) = msg.via_branch.as_deref().filter(|b| !b.is_empty()) {
            self.served
                .entry(TxnKey { uas: msg.dst.as_str(), call_id: call, branch: BranchName(branch) })
                .or_insert(Served {
                    msg: mi,
                    ts_us: msg.at_us,
                    method: method.as_str(),
                    client: msg.src.as_str(),
                    requires_100rel: head.is_some_and(sniff::require_has_100rel),
                    offers_100rel: head.is_some_and(offers_100rel),
                    dialog: msg.to_tag.as_deref().unwrap_or_default(),
                    rack: head.and_then(rack_triple).map(|(rseq, cseq, method)| Rack {
                        rseq,
                        cseq,
                        on_invite: method == "INVITE",
                    }),
                });
        }
        if method.eq_ignore_ascii_case("PRACK") {
            let Some((rseq, cseq)) = head.and_then(rack_of) else {
                self.unreadable_prack.insert((self.parties.sent_by(msg), call));
                return;
            };
            let dialog = msg.to_tag.as_deref().unwrap_or_default();
            let at = self.acked_at.entry((cseq, dialog, rseq)).or_insert(msg.at_us);
            *at = (*at).min(msg.at_us);
            let (to, by) = (self.parties.took(msg), self.parties.sent_by(msg));
            for (ledger, agent) in [(&mut self.pracked_to, to), (&mut self.pracked_by, by)] {
                let at = ledger.entry((agent, call, dialog, cseq, rseq)).or_insert(msg.at_us);
                *at = (*at).min(msg.at_us);
            }
        }
    }

    fn absorb(&mut self, sides: &Sides<'a>, mi: usize, msg: &'a Msg) {
        let head = msg.head.as_deref();
        self.absorb_transaction(sides, mi, msg, head);
        let (sender, taker) = (self.parties.sent_by(msg), self.parties.took(msg));
        if msg.is_request("INVITE") {
            let call = msg.call_id.as_str();
            let from_tag = msg.from_tag.as_deref().unwrap_or_default();
            let first = self.invite_first_us.entry((call, from_tag, msg.cseq)).or_insert(msg.at_us);
            *first = (*first).min(msg.at_us);
            self.opened.entry((sender, call, msg.cseq)).or_insert(msg.at_us);
            let dialog_creating = msg.to_tag.is_none();
            self.invite.entry((sender, call, msg.cseq)).or_insert(Invite {
                offers_100rel: head.is_some_and(offers_100rel),
                dialog_creating,
                msg: mi,
            });
            if dialog_creating {
                self.invite_taken.entry((msg.dst.as_str(), call)).or_insert(msg.at_us);
            }
            if let Some(branch) = msg.via_branch.as_deref().filter(|b| !b.is_empty()) {
                self.invite_branch.entry((sender, call, msg.cseq)).or_insert(branch);
            }
        } else if msg.is_request("ACK") {
            if let Some(branch) = msg.via_branch.as_deref().filter(|b| !b.is_empty()) {
                self.acked_on
                    .entry((sender, msg.call_id.as_str(), branch))
                    .or_insert((mi, msg.at_us));
            }
        } else if msg.is_request("BYE") {
            let dialog = msg.from_tag.as_deref().unwrap_or_default();
            let at = self.byed_at.entry((taker, msg.call_id.as_str(), dialog)).or_insert(msg.at_us);
            *at = (*at).min(msg.at_us);
            let to_tag = msg.to_tag.as_deref().unwrap_or_default();
            for own in [(sender, dialog), (taker, to_tag)] {
                let key = (own.0, msg.call_id.as_str(), own.1);
                let at = self.bye_ended_at.entry(key).or_insert(msg.at_us);
                *at = (*at).min(msg.at_us);
            }
        } else if msg.is_request("CANCEL") {
            let at = self
                .cancelled_at
                .entry((sender, msg.call_id.as_str(), msg.cseq))
                .or_insert(msg.at_us);
            *at = (*at).min(msg.at_us);
        } else if msg.is_request("PRACK") {
            let rack = head.and_then(rack_of);
            let dialog = msg.to_tag.as_deref().unwrap_or_default();
            self.pracks.push(Prack {
                msg: mi,
                hop: msg.hop,
                ts_us: msg.at_us,
                src: msg.src.as_str(),
                dst: msg.dst.as_str(),
                src_agent: sender,
                dst_agent: taker,
                call_id: msg.call_id.as_str(),
                dialog,
                rack,
                rack_triple: head.and_then(rack_triple),
            });
        } else if let Some(status) = msg.status() {
            if !msg.cseq_method.eq_ignore_ascii_case("INVITE") {
                return;
            }
            if status >= 200 {
                self.answered_finally((taker, msg.call_id.as_str(), msg.cseq), msg.at_us, status);
                return;
            }
            let Some(head) = head else { return };
            // §3: 100 is never reliable, and the marker is BOTH headers.
            if status < 101 || !sniff::require_has_100rel(head) {
                return;
            }
            let Some(rseq) = sniff::rseq_of(head) else { return };
            let dialog = msg.to_tag.as_deref().unwrap_or_default();
            let call = msg.call_id.as_str();
            let last =
                self.propagated.entry((sender, call, msg.cseq, dialog, rseq)).or_insert(msg.at_us);
            *last = (*last).max(msg.at_us);
            let common = Reliable {
                msg: mi,
                hop: msg.hop,
                ts_us: msg.at_us,
                status,
                cseq: msg.cseq,
                rseq,
                peer: msg.src.as_str(),
                own: sides.uac(msg),
            };
            self.owed
                .entry(ObligationKey {
                    uac: taker,
                    call: msg.call_id.as_str(),
                    cseq: msg.cseq,
                    dialog,
                    rseq,
                })
                .or_insert(common);
            self.taken.entry((taker, call, dialog)).or_default().push(common);
            self.emitted.entry((sender, call, dialog)).or_default().push(Reliable {
                peer: msg.dst.as_str(),
                own: msg.src.as_str(),
                ..common
            });
        }
    }

    /// The occasion half of the server-transaction walk: the responses each
    /// endpoint ANSWERED with on a branch, and the per-call `RSeq` facts a
    /// PRACK is weighed against. Repeats never reach it — a retransmission is
    /// not a second answer — and the facts a repeat restates are
    /// [`Reading::restated`]'s.
    ///
    /// **A message with no top-Via branch keys no transaction.** The branch IS
    /// the pairing; without one, no response can be matched to the request it
    /// answers, and the reading states nothing rather than guessing. A
    /// response is filed under the socket its request reached, whichever
    /// socket of the UAS sent it (`Sides`), as [`Reading::restated`] files
    /// that request.
    fn absorb_transaction(
        &mut self,
        sides: &Sides<'a>,
        mi: usize,
        msg: &'a Msg,
        head: Option<&[u8]>,
    ) {
        let call = msg.call_id.as_str();
        let branch = msg.via_branch.as_deref().filter(|b| !b.is_empty());
        match &msg.kind {
            Kind::Request { .. } => {}
            Kind::Response { status } => {
                let status = *status;
                if let Some(branch) = branch {
                    self.answers
                        .entry(TxnKey {
                            uas: sides.uas(msg),
                            call_id: call,
                            branch: BranchName(branch),
                        })
                        .or_default()
                        .push(Answer {
                            msg: mi,
                            hop: msg.hop,
                            ts_us: msg.at_us,
                            status,
                            cseq: msg.cseq,
                            taker: msg.dst.as_str(),
                            method: msg.cseq_method.as_str(),
                            requires_100rel: head.is_some_and(sniff::require_has_100rel),
                            rejects_100rel: head
                                .is_some_and(|h| lists_option(h, "Unsupported", "100rel")),
                            rseq: head.and_then(sniff::rseq_of),
                            to_tag: msg.to_tag.as_deref().unwrap_or_default(),
                            description: msg.carries_description(),
                            readable: head.is_some(),
                        });
                }
                let Some(rseq) = head.and_then(sniff::rseq_of) else { return };
                if status == 100 {
                    // §4: a 100 is never reliable, so an RSeq on one is a
                    // temptation rather than an obligation.
                    if head.is_some_and(sniff::require_has_100rel) {
                        let uac = self.parties.took(msg);
                        self.trying_100rel.entry((uac, call)).or_default().push(Trying {
                            msg: mi,
                            ts_us: msg.at_us,
                            cseq: msg.cseq,
                            rseq,
                            peer: msg.src.as_str(),
                            own: sides.uac(msg),
                        });
                    }
                } else if (101..200).contains(&status) {
                    let uac = self.parties.took(msg);
                    self.rseqs_taken.entry((uac, call)).or_default().insert(rseq);
                }
            }
        }
    }

    /// The responses one endpoint sent on one server transaction, in emission
    /// order; empty where this vantage carried none.
    pub(super) fn answers_on(&self, key: &TxnKey<'a>) -> &[Answer<'a>] {
        self.answers.get(key).map_or(&[][..], Vec::as_slice)
    }

    /// The request `answer`, sent on the transaction `key`, answers: the one
    /// its CSeq method names (RFC 3261 §17.1.3). `None` where this vantage did
    /// not carry it, whatever else rode its branch.
    pub(super) fn request_answered(
        &self,
        key: &TxnKey<'a>,
        answer: &Answer<'a>,
    ) -> Option<&Served<'a>> {
        self.served.get(key).filter(|request| answer.answers(request.method))
    }

    /// The `(RSeq, INVITE CSeq-num)` pairs sent reliably on the `dialog` early
    /// dialog of `call` before `ts_us`, by `uas` or to `uac` — what a PRACK
    /// from `uac` arriving at `uas` then could legitimately name (§3, §7.2).
    /// By `uas`: the PRACK may come straight from a UAC whose provisionals
    /// came through a proxy. To `uac`: the PRACK reaches the UAS at its
    /// Contact, which need not be the address its provisionals came from (§4).
    /// The To tag keeps forks apart: each numbers its own `RSeq`s. `uas` and
    /// `uac` stand for their user agents.
    pub(super) fn reliably_sent_before(
        &self,
        uas: &str,
        uac: &str,
        call: &str,
        dialog: &str,
        ts_us: u64,
    ) -> BTreeSet<(u64, u32)> {
        self.answers
            .iter()
            .filter(|(k, _)| k.call_id == call)
            .flat_map(|(k, list)| list.iter().map(move |a| (k, a)))
            .filter(|(k, a)| {
                self.parties.same(call, k.uas, uas) || self.parties.same(call, a.taker, uac)
            })
            .map(|(_, a)| a)
            .filter(|a| a.ts_us < ts_us && a.reliable_1xx() && a.to_tag == dialog)
            .filter_map(|a| a.rseq.map(|rseq| (rseq, a.cseq)))
            .collect()
    }

    /// Whether a PRACK naming `(INVITE CSeq, RSeq)` on that early dialog of
    /// `call` was taken by `uas`, or sent by `uac`, the endpoint the
    /// provisional went to, between the provisional and a later emission of
    /// `uas`: the PRACK may come straight from a UAC behind a proxy, or reach
    /// the UAS at a Contact that is not the address it answers from (§4).
    /// `uas` and `uac` stand for their user agents.
    pub(super) fn pracked_between(
        &self,
        (uas, uac): (&'a str, &'a str),
        (call, dialog, cseq, rseq): (&str, &str, u32, u64),
        after: u64,
        before: u64,
    ) -> bool {
        let (uas, uac) = (self.parties.agent(call, uas), self.parties.agent(call, uac));
        let to = self.pracked_to.get(&(uas, call, dialog, cseq, rseq));
        let by = self.pracked_by.get(&(uac, call, dialog, cseq, rseq));
        [to, by].into_iter().flatten().any(|at| *at > after && *at < before)
    }

    fn answered_finally(&mut self, key: (&'a str, &'a str, u32), ts_us: u64, status: u16) {
        if self.final_at.get(&key).is_none_or(|at| ts_us < *at) {
            self.final_at.insert(key, ts_us);
            self.final_status.insert(key, status);
        }
    }

    /// Whether the INVITE `invite` names, `(UAC's user agent, Call-ID, CSeq
    /// number)`, created early dialogs and its first final at the UAC was a
    /// 3xx–6xx: that final ended every one of them (RFC 3261 §12.3,
    /// §13.2.2.3).
    pub(super) fn failed_dialog_creating(&self, invite: (&'a str, &'a str, u32)) -> bool {
        self.invite.get(&invite).is_some_and(|i| i.dialog_creating)
            && self.final_status.get(&invite).is_some_and(|status| *status >= 300)
    }

    /// The UAC's own ACK of the failure of the INVITE `invite` names, where
    /// [`Reading::failed_dialog_creating`] holds: the first ACK that agent
    /// sent on the INVITE's branch once the final had reached it, as its
    /// index in the view and when it left. That ACK proves the final had
    /// reached the UAC: what it sends after cannot have crossed it on the
    /// wire. It is the client transaction's (§17.1.1.3), so its transaction
    /// user may read the final later ([`Reading::queued_at_the_final`]).
    pub(super) fn failure_acked(&self, invite: (&'a str, &'a str, u32)) -> Option<(usize, u64)> {
        if !self.failed_dialog_creating(invite) {
            return None;
        }
        let (uac, call, _) = invite;
        let branch = self.invite_branch.get(&invite)?;
        let final_us = self.final_at.get(&invite)?;
        self.acked_on.get(&(uac, call, *branch)).copied().filter(|(_, at)| at >= final_us)
    }

    /// Whether what reached the UAC of `invite` at `taken_us` may still have
    /// waited for its transaction user when the first final to that INVITE
    /// came: it came ahead of that final by less than [`SAME_INSTANT_US`], and
    /// no CANCEL of the INVITE left in between, which shows the user acted.
    pub(super) fn queued_at_the_final(
        &self,
        invite: (&'a str, &'a str, u32),
        taken_us: u64,
    ) -> bool {
        let Some(final_us) = self.final_at.get(&invite) else { return false };
        let acted = || {
            self.cancelled_at.get(&invite).is_some_and(|c| (taken_us + 1..*final_us).contains(c))
        };
        taken_us < *final_us && final_us - taken_us < SAME_INSTANT_US && !acted()
    }

    /// Whether what calls for the PRACK `p` may still have waited for its
    /// sender's transaction user when the final came
    /// ([`Reading::queued_at_the_final`]): the provisional it names, or, at a
    /// B2BUA that passed that provisional on, its caller's PRACK. `msgs` is
    /// the view this reading is of.
    pub(super) fn called_for_at_the_final(&self, p: &Prack<'a>, msgs: &'a [Msg]) -> bool {
        let Some((rseq, cseq)) = p.rack else { return false };
        let key = ObligationKey { uac: p.src_agent, call: p.call_id, cseq, dialog: p.dialog, rseq };
        let Some(provisional) = self.owed.get(&key) else { return false };
        let took_at = msgs.get(provisional.msg).map_or(p.src_agent, |m| m.dst.as_str());
        let callers_prack = self
            .shown_to_caller(&key, took_at, provisional.ts_us)
            .flatten()
            .and_then(|shown| self.pracked_to.get(&shown).copied());
        [Some(provisional.ts_us), callers_prack]
            .into_iter()
            .flatten()
            .any(|at| self.queued_at_the_final((key.uac, key.call, cseq), at))
    }

    /// When the transaction `p` rides, its Via `branch`, was first sighted at
    /// its taker: `p` is a retransmission when that is earlier than `p`.
    pub(super) fn prack_txn_opened(&self, p: &Prack<'a>, branch: &'a str) -> Option<u64> {
        let key = TxnKey { uas: p.dst, call_id: p.call_id, branch: BranchName(branch) };
        self.served.get(&key).map(|s| s.ts_us)
    }

    /// Whether the UAC of the obligation `key`, a B2BUA there, passed the
    /// provisional on to a caller ([`Reading::shown_to_caller`]) who had not
    /// PRACKed it before `final_us`; `None` where the view holds no caller's
    /// call for that UAC.
    pub(super) fn relayed_unpracked(
        &self,
        key: &ObligationKey<'a>,
        took_at: &'a str,
        taken_us: u64,
        final_us: u64,
    ) -> Option<bool> {
        let shown = self.shown_to_caller(key, took_at, taken_us)?;
        Some(shown.is_some_and(|p| self.pracked_to.get(&p).is_none_or(|at| *at >= final_us)))
    }

    /// The provisional the UAC of the obligation `key`, a B2BUA there, sent
    /// its caller for the one it took at `took_at` at `taken_us`, as a PRACK
    /// of hers would name it: `None` where the view holds no caller's call for
    /// that UAC, `Some(None)` where it passed the provisional on to no one.
    /// The caller's call is the one whose dialog-creating INVITE that UAC took
    /// LAST before it opened the obligation's INVITE; the provisional passed
    /// on is the first reliable one it sent there from `taken_us` on. The
    /// stack mints its own `RSeq` on each face, so the pairing is by order,
    /// never by number. The UAC is every socket its transactions tie to it on
    /// `key`'s call, and on the caller's call every socket tied there to one
    /// of those ([`Parties`]).
    fn shown_to_caller(
        &self,
        key: &ObligationKey<'a>,
        took_at: &'a str,
        taken_us: u64,
    ) -> Option<Option<PrackKey<'a>>> {
        let ObligationKey { uac, call, cseq, .. } = *key;
        let dialled_us = self.opened.get(&(uac, call, cseq)).copied()?;
        let held: BTreeSet<&str> =
            [uac, took_at].into_iter().flat_map(|ep| self.parties.held_on(call, ep)).collect();
        let upstream = self
            .invite_taken
            .iter()
            .filter(|((dst, c), at)| {
                *c != call
                    && **at < dialled_us
                    && held.iter().any(|ep| self.parties.same(c, dst, ep))
            })
            .max_by_key(|(_, at)| **at)
            .map(|(k, _)| *k);
        let (b2bua_at, up) = upstream?;
        let shown = self
            .emitted
            .iter()
            .filter(|((sender, c, _), _)| *c == up && self.parties.same(up, sender, b2bua_at))
            .flat_map(|((_, _, dialog), sent)| sent.iter().map(move |r| (*dialog, r)))
            .filter(|(_, r)| r.ts_us >= taken_us)
            .min_by_key(|(_, r)| r.ts_us);
        let b2bua = self.parties.agent(up, b2bua_at);
        Some(shown.map(|(dialog, r)| (b2bua, up, dialog, r.cseq, r.rseq)))
    }

    /// The INVITE CSeq numbers the user agent `agent` opened on `call`.
    pub(super) fn invites_opened_by(&self, agent: &str, call: &str) -> Vec<u32> {
        let mine = |(ep, c, _): &&(&str, &str, u32)| *ep == agent && *c == call;
        self.invite.keys().filter(mine).map(|(_, _, cseq)| *cseq).collect()
    }

    pub(super) fn pracked_before(&self, r: &Reliable<'a>, dialog: &'a str, ts_us: u64) -> bool {
        self.acked_at.get(&(r.cseq, dialog, r.rseq)).is_some_and(|at| *at < ts_us)
    }

    /// The user agent `agent` passed this provisional on rather than
    /// originating it: the same `RSeq` reached it earlier on `call`.
    pub(super) fn relayed_provisional(
        &self,
        (agent, call, dialog): (&'a str, &'a str, &'a str),
        r: &Reliable<'a>,
    ) -> bool {
        self.taken.get(&(agent, call, dialog)).is_some_and(|list| {
            list.iter().any(|q| q.cseq == r.cseq && q.rseq == r.rseq && q.ts_us < r.ts_us)
        })
    }

    /// The sender's user agent passed this PRACK on rather than originating
    /// it: the same `RAck` reached it earlier on this view.
    pub(super) fn relayed_prack(&self, p: &Prack<'a>) -> bool {
        p.rack.is_some_and(|rack| {
            self.pracks
                .iter()
                .any(|q| q.dst_agent == p.src_agent && q.rack == Some(rack) && q.ts_us < p.ts_us)
        })
    }
}

/// Whether an INVITE offers `100rel`, in `Require` (RFC 3262 §3: the UAS MUST
/// then send reliably) or in `Supported` (it MAY).
fn offers_100rel(raw: &[u8]) -> bool {
    sniff::require_has_100rel(raw) || lists_option(raw, "Supported", "100rel")
}

/// Whether the set-like header `name` lists `tag` (RFC 3261 §7.3.1: option
/// tags are case-insensitive, comma folds and repeated rows unioned).
fn lists_option(raw: &[u8], name: &str, tag: &str) -> bool {
    sniff::option_tags(raw, name).iter().any(|t| t.eq_ignore_ascii_case(tag))
}

/// The FULL `(response-num, CSeq-num, method)` a PRACK's `RAck` names
/// (RFC 3262 §7.2), the method ASCII-uppercased. Unlike [`rack_of`] it accepts
/// any method: what identifies one PRACK as the copy of another is the triple
/// its sender wrote, not the triple it should have written.
fn rack_triple(raw: &[u8]) -> Option<(u64, u32, String)> {
    let value = sniff::header_value(raw, "RAck")?;
    let rack = RAck::parse(&SipStr::owned(&value)).ok()?;
    Some((u64::from(rack.rseq()), rack.seq(), rack.method().as_str().to_ascii_uppercase()))
}

/// The `(RSeq, CSeq number)` a PRACK's `RAck` names, for an INVITE
/// (RFC 3262 §7.2). `None` for an absent, unparseable or non-INVITE `RAck` —
/// every one of which leaves the obligation undecidable rather than unmet.
fn rack_of(raw: &[u8]) -> Option<(u64, u32)> {
    let value = sniff::header_value(raw, "RAck")?;
    let rack = RAck::parse(&SipStr::owned(&value)).ok()?;
    rack.method()
        .as_str()
        .eq_ignore_ascii_case("INVITE")
        .then_some((u64::from(rack.rseq()), rack.seq()))
}
