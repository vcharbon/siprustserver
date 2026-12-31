//! A CANCEL received for an INVITE server transaction (RFC 3261 §9.2): the
//! INVITE it names answered 487 and the CANCEL 200 while that INVITE is
//! active, the 487 of a re-INVITE left to the consumer
//! (`consumer_ends_cancelled_reinvite`, `layer::held_cancel`); the CANCEL
//! alone answered 200 once the INVITE took its final or the CANCEL was taken
//! already, and handed up through a non-INVITE transaction of its own when no
//! INVITE here matches it. The rest of the server transaction lives in
//! `layer::server`.

use bytes::Bytes;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::header::Via;
use sip_message::{Method, SipMessage, SipRequest};

use crate::event::TransactionEvent;
use call::TxnKind;

use super::call_id_budget::Retired;
use super::copy_gate::opening_copies;
use super::home::{Arrival, HomeId, Homes};
use super::key::{ServerTxnId, ServerTxnKey};
use super::owner::Owner;
use super::reliable::{Back, Toward};
use super::txn::{NewTransaction, Transaction, TxnId, TxnState, UnsentCancel};
use super::unattributed_lane::Lane;
use super::unrepeated::Dropped;

impl Owner {
    /// RFC 3261 §9.2 at this layer: a CANCEL matching an active INVITE server
    /// transaction of the home it arrived on, never one of another home
    /// (ADR-0079 §4), is answered 200 and its INVITE 487, the 487 of a re-INVITE
    /// left to the consumer instead (`consumer_ends_cancelled_reinvite`), and
    /// `Cancelled` is emitted; `true`. Its copies, once the INVITE took its
    /// final or while a re-INVITE left open awaits it, draw the 200 again on
    /// the RFC schedule ([`cancel_copy_owed`](Self::cancel_copy_owed)), never
    /// handed up; past that INVITE's transaction, from the record it left,
    /// until 64·T1 after the CANCEL. One matching nothing
    /// here is the TU's to answer — a call it holds for a peer may hold the
    /// INVITE the CANCEL names, and only the TU can rebuild that transaction
    /// and re-offer the CANCEL — so it is handed up unanswered as a `Message`
    /// carrying `datagram`, through a transaction of its own
    /// ([`take_stray_cancel`](Self::take_stray_cancel), `false`); a re-offer
    /// (`datagram` `None`) still unmatched is handed nowhere. The 200 goes to
    /// the CANCEL's response target, the 487 to the INVITE transaction's
    /// destination (§18.2.2). A CANCEL with a transaction of its own is
    /// answered through it: the 200 settles it, and once it holds a final
    /// (that 200 or the TU's 481) that final answers every copy on one count
    /// (§17.2.2), before any INVITE is looked up, so a copy never cancels an
    /// INVITE rebuilt on its branch after the CANCEL was answered. The
    /// `Cancelled` a CANCEL from the wire draws for an INVITE filed attributed
    /// to no call rides the unattributed lane behind that INVITE
    /// ([`cancelled_lane`](Self::cancelled_lane)): one that finds that lane
    /// full is dropped before it is answered, `false`, and its copy judged
    /// afresh; on a connection it is answered, its event waiting for the lane's
    /// room. A re-offer's rides the event queue: its consumer took the
    /// INVITE.
    pub(super) async fn handle_cancel(
        &mut self,
        homes: &Homes,
        req: SipRequest,
        (src, home): Arrival,
        datagram: Option<Bytes>,
    ) -> bool {
        let cancel_dest = self.answered_at(&req, src, home);
        let asker = cancel_dest.back();
        let call_id = req.call_id();
        let from = req.from();
        let from_tag = from.tag().unwrap_or_default();

        // The CANCEL shares its INVITE's top-Via branch and sent-by (RFC 3261
        // §9.1), the INVITE transaction's key (§9.2, §17.2.3): one lookup, and
        // a miss is no match. Call-ID and From-tag are confirmed on the hit.
        let cancel_via = req.top_via();
        if self.cancel_answers_held(cancel_via, (asker.as_deref(), home)) {
            return true;
        }
        if self.cancel_answered_in_own_txn(&req, home) {
            self.replay_cached(homes, &req, (src, home)).await;
            return true;
        }
        let is_cancel_target = |t: &Transaction| {
            t.kind == TxnKind::Invite
                && t.call_id == call_id.as_str()
                && t.from_tag == from_tag
                && t.state.is_active()
        };
        let matched = self.cancelled_invite(cancel_via, (asker.as_deref(), home), is_cancel_target);

        // A server INVITE txn that has sent its final is still held — Accepted
        // after a 2xx for Timer L (RFC 6026 §7.1), Completed after a non-2xx for
        // Timer H and Confirmed after its ACK for Timer I (RFC 3261 §17.2.1) —
        // so a CANCEL matching it has no effect and is answered 200 under the
        // final's To-tag (RFC 3261 §9.2): no 487, no `Cancelled`, and the
        // established call upstream is untouched.
        if matched.is_none() {
            let is_answered_target = |t: &Transaction| {
                t.kind == TxnKind::Invite
                    && t.call_id == call_id.as_str()
                    && t.from_tag == from_tag
                    && matches!(
                        t.state,
                        TxnState::Completed | TxnState::Confirmed | TxnState::Accepted
                    )
            };
            if let Some(key) =
                self.cancelled_invite(cancel_via, (asker.as_deref(), home), is_answered_target)
            {
                if !self.cancel_copy_owed(key.id()) {
                    return true;
                }
                let homed = (homes, home);
                let to_tag = self.uas_to_tag_of(key.id());
                let opts = GenerateResponseOpts { to_tag, ..Default::default() };
                if let Ok(cancel_ok) = generate_response(&req, 200, "OK", &opts) {
                    self.settle_cancel_txn(&req, home, cancel_ok.image());
                    self.send_buffer(homed, call_id.as_str(), cancel_ok.image(), cancel_dest).await;
                }
                return true;
            }
        }

        // No INVITE server txn this CANCEL names: no 200, no 487, no
        // Cancelled. The TU decides between the §9.2 481 and a re-offer
        // against a rebuilt INVITE.
        let key = match matched {
            Some(key) => key,
            None => {
                if let Some(datagram) = datagram {
                    self.take_stray_cancel(homes, req, (src, home), datagram).await;
                }
                return false;
            }
        };

        let id = key.id();
        let (invite_cseq, in_dialog) = self.cancel_scope(id);
        let homed = (homes, home);
        if self.server(id).is_some_and(|t| t.cancel_copies.is_some()) {
            return self.answer_cancel_copy(homed, &req, id, cancel_dest).await;
        }
        let lane = if datagram.is_some() { self.cancelled_lane(id) } else { Lane::Events };
        if !self.is_reliable(home) && !self.lane_has_room(lane) {
            return false;
        }

        // Resolve (and lazily pin) the UAS To-tag on the matched INVITE: the
        // tag both answers carry, reported upstream with the event.
        let uas_to_tag = self.uas_to_tag_of(id);
        let cancelled = TransactionEvent::Cancelled {
            call_id: call_id.as_str().to_string(),
            from_tag: from_tag.to_string(),
            invite_cseq,
            in_dialog,
            headers: req.headers().to_vec(),
            to_tag: uas_to_tag,
            home,
            peer: self.sender.clone(),
            zone: self.zone.clone(),
        };
        self.emit_critical_on(lane, cancelled);
        self.answer_cancelled(homed, &req, &key, cancel_dest).await;
        true
    }

    /// What a CANCEL states of the INVITE server transaction `id` it matched
    /// (RFC 3261 §9), while that one keeps its request: its CSeq number, and
    /// whether it was an in-dialog re-INVITE (`To` already tagged). The consumer
    /// scopes the cancellation to that one transaction with them instead of
    /// tearing the whole call down.
    fn cancel_scope(&self, id: ServerTxnId<'_>) -> (Option<u32>, bool) {
        self.server(id)
            .and_then(|t| t.original_request.as_ref())
            .map(|r| (Some(r.cseq().seq()), r.to().tag().is_some()))
            .unwrap_or((None, false))
    }

    /// Answer the CANCEL `req` the consumer was told of, 200 to `cancel_dest`,
    /// and the active INVITE `key` it names, 487, or hold both
    /// (`layer::held_cancel`). The CANCEL counts as taken from here on: a copy of
    /// one the consumer was not told of is judged afresh.
    async fn answer_cancelled(
        &mut self,
        homed: (&Homes, HomeId),
        req: &SipRequest,
        key: &ServerTxnKey,
        cancel_dest: Toward,
    ) {
        let id = key.id();
        self.note_first_cancel(id);
        let call_id = req.call_id();
        let (invite_cseq, in_dialog) = self.cancel_scope(id);
        let uas_to_tag = self.uas_to_tag_of(id);
        let invite_open = in_dialog && self.consumer_ends_cancelled_reinvite;

        // 200 OK to the CANCEL itself. This 200 and the 487 below are the
        // layer's own answers: they carry no header the TU states on its
        // messages.
        // A request whose lines no response can echo draws none.
        let opts = GenerateResponseOpts { to_tag: uas_to_tag, ..Default::default() };
        let hold = self.holds_cancel_answers() || invite_open;
        let cancel_ok = generate_response(req, 200, "OK", &opts).ok();
        let cancel_ok = cancel_ok.map(|ok| (ok.image().clone(), cancel_dest.clone()));
        if let Some((buf, _)) = cancel_ok.as_ref() {
            self.settle_cancel_txn(req, homed.1, buf);
        }
        if let Some((buf, dest)) = cancel_ok.as_ref().filter(|_| !hold) {
            self.send_buffer(homed, call_id.as_str(), buf, dest.clone()).await;
        }

        // 487 Request Terminated on the matched INVITE.
        let invite_dest =
            self.server(id).and_then(Transaction::toward).unwrap_or(cancel_dest.clone());
        let original = self.server(id).and_then(|t| t.original_request.clone());
        let terminated =
            original.and_then(|o| generate_response(&o, 487, "Request Terminated", &opts).ok());
        let mut held_487 = None;
        if let Some(terminated) = terminated {
            let terminated_buf = terminated.image().clone();
            if hold {
                held_487 = Some((terminated_buf.clone(), invite_dest.clone()));
            } else {
                self.send_buffer(homed, call_id.as_str(), &terminated_buf, invite_dest).await;
            }
            self.record_uas_tag(id, &terminated);
            if !invite_open {
                self.complete_with_487(id, terminated_buf);
            }
            // The layer's own final holds the transaction like a TU's: Timer G
            // repeats the 487 until the ACK, Timer H bounds it (§17.2.1);
            // from its release when it is held.
            if !hold {
                self.arm_final_hold(id, TxnKind::Invite, 487);
            }
        }
        if hold {
            let held_as = (
                call_id.as_str().to_string(),
                req.from().tag().unwrap_or_default().to_string(),
                invite_cseq.unwrap_or_default(),
                homed.1,
                self.sender_name(),
            );
            let answers = UnsentCancel { cancel_ok, terminated: held_487, held_as, invite_open };
            self.hold_cancel_answers(key, answers);
        }
    }

    /// The turn of the CANCEL `req` was cut short behind its report, which goes
    /// up once: its INVITE takes the answers it is still owed, or the hold of the
    /// 487 it took.
    pub(super) async fn finish_cut_cancel(
        &mut self,
        homed: (&Homes, HomeId),
        req: &SipRequest,
        cancel_dest: Toward,
    ) {
        let (call_id, from) = (req.call_id(), req.from());
        let is_unanswered = |t: &Transaction| {
            t.kind == TxnKind::Invite
                && t.call_id == call_id.as_str()
                && t.from_tag == from.tag().unwrap_or_default()
                && t.unsent_cancel.is_none()
        };
        let asker = cancel_dest.back();
        let named =
            self.cancelled_invite(req.top_via(), (asker.as_deref(), homed.1), is_unanswered);
        let Some(key) = named else { return };
        if self.server(key.id()).is_some_and(|t| t.state.is_active()) {
            self.answer_cancelled(homed, req, &key, cancel_dest).await;
        } else {
            self.settle_answered(key.id());
        }
    }

    /// A copy of the CANCEL `req` the still active INVITE server transaction
    /// `id` already took, its INVITE left open for the consumer's final
    /// ([`TransactionConfig::consumer_ends_cancelled_reinvite`](crate::TransactionConfig)):
    /// answered 200 again on the RFC schedule (§17.2.2), handed up never;
    /// `true`.
    async fn answer_cancel_copy(
        &mut self,
        homed: (&Homes, HomeId),
        req: &SipRequest,
        id: ServerTxnId<'_>,
        dest: Toward,
    ) -> bool {
        if !self.cancel_copy_owed(id) {
            return true;
        }
        let to_tag = self.uas_to_tag_of(id);
        self.send_cancel_ok(homed, req, to_tag, dest).await;
        true
    }

    /// Send the CANCEL `req` the layer's own 200 under `to_tag` to `dest`,
    /// its response target, from the home `homed` names; a request whose
    /// lines no response can echo draws none.
    async fn send_cancel_ok(
        &mut self,
        homed: (&Homes, HomeId),
        req: &SipRequest,
        to_tag: Option<String>,
        dest: Toward,
    ) {
        let opts = GenerateResponseOpts { to_tag, ..Default::default() };
        if let Ok(ok) = generate_response(req, 200, "OK", &opts) {
            self.send_buffer(homed, req.call_id().as_str(), ok.image(), dest).await;
        }
    }

    /// The INVITE server transaction `id` takes `terminated`, the layer's 487,
    /// as its final: Completed, its request gone (§17.2.1).
    pub(super) fn complete_with_487(&mut self, id: ServerTxnId<'_>, terminated: Bytes) {
        if let Some(txn) = self.server_mut(id) {
            txn.state = TxnState::Completed;
            txn.last_response = Some(terminated);
            txn.last_response_status = Some(487);
            txn.original_request = None;
        }
    }

    /// A CANCEL received from `src` as `datagram` that names no INVITE here
    /// is answered through a non-INVITE server transaction of its own (RFC
    /// 3261 §9.2, ADR-0063 §1): handed up once, for the TU's 481 or its
    /// re-offer, its copies answered from that transaction on the RFC
    /// schedule. That transaction keeps the CANCEL, so its answer carries the
    /// To-tag the CANCEL named (§8.2.6.2, `layer::bind`). A copy whose
    /// transaction left meets the record it left: past the schedule it is
    /// absorbed. A copy of a CANCEL its INVITE answered 200 meets the record
    /// that INVITE's transaction left: it draws that 200 again on the
    /// schedule (§17.2.2), never handed up. A CANCEL the event queue drops,
    /// or one the TU answers statelessly (`layer::stateless_answer`), leaves
    /// no transaction behind.
    async fn take_stray_cancel(
        &mut self,
        homes: &Homes,
        req: SipRequest,
        (src, home): Arrival,
        datagram: Bytes,
    ) {
        if self.replay_cached(homes, &req, (src, home)).await {
            return;
        }
        let retired = self.retired_copy(&req, home);
        match retired {
            Retired::Absorbed => return,
            Retired::Answered(to_tag) => {
                let dest = self.answered_at(&req, src, home);
                self.send_cancel_ok((homes, home), &req, Some(to_tag), dest).await;
                return;
            }
            Retired::Unknown | Retired::Reopens(_) => {}
        }
        let Some(key) = ServerTxnKey::of(&req) else { return };
        let toward = self.answered_at(&req, src, home);
        let head = NewTransaction {
            id: TxnId::Server(key.clone()),
            kind: TxnKind::NonInvite,
            method: Method::Cancel,
            cseq: req.cseq().seq(),
            call_id: req.call_id().as_str().to_string(),
            from_tag: req.from().tag().unwrap_or_default().to_string(),
            original_request: Some(req.clone()),
            call_ref: None,
            leg_id: None,
            incarnation_mark: None,
            state: TxnState::Trying,
            destination: Some(toward.address()),
            home,
        };
        let continued = matches!(retired, Retired::Reopens(_));
        let copies = opening_copies(&Method::Cancel, retired);
        let zone = self.zone.clone();
        self.open_txn_with(head, |txn| {
            txn.copies = Some(copies);
            txn.back = toward.back();
            txn.zone = zone;
        });
        let event = TransactionEvent::Message {
            message: Box::new(SipMessage::Request(req)),
            src,
            home,
            matched_client_txn: false,
            sent_for: None,
            datagram,
            peer: self.sender.clone(),
            zone: self.zone.clone(),
            opened_at: None,
        };
        if !self.emit(event) {
            self.owe_refusal_of(key.id(), Dropped::NoRoom);
            self.forget_unqueued(key.id(), continued);
        }
    }

    /// Whether the 200 to a CANCEL with top Via `via`, received `from` there, is
    /// still held: it answers the CANCEL's copies when released. Once it left
    /// with the 487 of an INVITE left open still held, a copy is answered
    /// again ([`Self::answer_cancel_copy`]).
    fn cancel_answers_held(&self, via: &Via, from: (Option<&Back>, HomeId)) -> bool {
        let held =
            |t: &Transaction| t.unsent_cancel.as_ref().is_some_and(|u| u.cancel_ok.is_some());
        self.cancelled_invite(via, from, held).is_some()
    }

    /// Whether the CANCEL `req`'s own server transaction (a stray CANCEL's,
    /// [`take_stray_cancel`](Self::take_stray_cancel)) on `home`, the home
    /// `req` arrived on, holds its final: that transaction answers every copy
    /// of it.
    fn cancel_answered_in_own_txn(&self, req: &SipRequest, home: HomeId) -> bool {
        ServerTxnId::of_request(req)
            .and_then(|id| self.server_on(id, home))
            .is_some_and(|t| !t.state.is_active())
    }

    /// The CANCEL `req`'s own server transaction on `home`, still unanswered,
    /// takes `ok`, the 200 this layer answers the CANCEL with, as its final:
    /// Completed under Timer J (RFC 3261 §17.2.2), so a later copy draws `ok`
    /// from it and the TU's own answer to the CANCEL is dropped. The CANCEL
    /// it kept goes: no answer is bound to its To-tag any more.
    fn settle_cancel_txn(&mut self, req: &SipRequest, home: HomeId, ok: &Bytes) {
        let Some(id) = ServerTxnId::of_request(req) else { return };
        let unanswered = |t: &&mut Transaction| t.home == home && t.state.is_active();
        let Some(txn) = self.server_mut(id).filter(unanswered) else { return };
        txn.state = TxnState::Completed;
        txn.last_response = Some(ok.clone());
        txn.last_response_status = Some(200);
        txn.original_request = None;
        self.arm_final_hold(id, TxnKind::NonInvite, 200);
    }

    /// The INVITE server transaction of `home` a CANCEL with top Via `via`
    /// received there names — the one on its branch and sent-by (§9.2,
    /// §17.2.3) — when the peer of `asker` opened it
    /// and `pick` accepts it.
    fn cancelled_invite(
        &self,
        via: &Via,
        (asker, home): (Option<&Back>, HomeId),
        pick: impl Fn(&Transaction) -> bool,
    ) -> Option<ServerTxnKey> {
        ServerTxnId::cancelled_invite(via)
            .and_then(|id| self.server_on(id, home))
            .filter(|t| !t.is_of_another_peer(asker, self.zone.as_ref()) && pick(t))
            .and_then(Transaction::server_key)
    }
}
