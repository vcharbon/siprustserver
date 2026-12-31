//! RFC 3261 §17.2 server (UAS) transactions: inbound request admission
//! (auto-100, cached-response replay for duplicates, an out-of-dialog OPTIONS
//! passed up with no transaction under `stateless_options`), ACK absorption and the
//! Timer I Confirmed hold, the RFC 6026 Accepted hold after a 2xx, TU
//! response sending (Timer H/J/L arming). Timer G non-2xx final
//! retransmission is `layer::timer_g`'s, a CANCEL of a server INVITE
//! `layer::server_cancel`'s;
//! the client (UAC) side is `layer::client`'s; a server INVITE rebuilt from
//! a record is `layer::seed`'s.

use std::net::SocketAddr;

use bytes::Bytes;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::header::ParamValue;
use sip_message::param_codec::decode_param;
use sip_message::received::{Received, Stamp};
use sip_message::{Method, SipMessage, SipRequest, SipResponse};
use tokio::time::Instant;

use crate::event::TransactionEvent;
use call::TxnKind;
use sip_retransmit::{Class, Schedule};

use super::backlog::NewInvite;
use super::call_id_budget::Retired;
use super::copy_gate::opening_copies;
use super::home::{Arrival, HomeId, Homes};
use super::key::{ServerTxnId, ServerTxnKey};
use super::lifetime::Hold;
use super::owner::Owner;
use super::reliable::{Back, Toward};
use super::txn::{NewTransaction, Timer, Transaction, TxnId, TxnRef, TxnState};
use super::unattributed_lane::Lane;
use super::unrepeated::Dropped;

impl Owner {
    /// Send a TU response through its server transaction and return the
    /// datagram that left: the response's own image (ADR-0025, ADR-0032 X3),
    /// re-rendered only where `bind_to_tag` held it to the bound To-tag. The
    /// transaction is the one its request matched (§17.2.3): the response
    /// echoes that request's top Via and CSeq method, and leaves to the
    /// destination the transaction holds (§18.2.2), whatever `dest` names.
    /// `dest` addresses only a response no transaction here holds. A CANCEL's
    /// response goes through the CANCEL's own transaction (a stray CANCEL's,
    /// `layer::server_cancel`); one no transaction holds leaves raw, never
    /// through, nor dropped by, the INVITE transaction on its branch.
    /// A transaction that has sent its final (Completed, Confirmed, Accepted)
    /// only retransmits the stored one (§17.2.1): any response the TU sends it
    /// after is dropped — a 200 racing the layer's own 487, a duplicate
    /// relayed final — so no second final leaves under another To-tag. The TU
    /// repeats its own 2xx raw (§13.3.1.4). A response a transaction holds
    /// leaves from that transaction's home, the one its request arrived on;
    /// any other from `home`.
    pub(super) async fn do_send_response(
        &mut self,
        (homes, home): (&Homes, HomeId),
        msg: SipResponse,
        dest: SocketAddr,
    ) -> Bytes {
        let status = msg.status();
        let cseq_method = msg.cseq().method().clone();

        let held = ServerTxnId::of_response(&msg).and_then(|id| self.server(id));
        if let Some(txn) = held {
            if matches!(txn.state, TxnState::Completed | TxnState::Confirmed | TxnState::Accepted) {
                return msg.image().clone();
            }
        }
        let cancel_unheld = cseq_method == Method::Cancel && held.is_none();
        let answering = held.map_or(home, |t| t.home);

        let msg = self.bind_to_tag(msg, answering);
        let outbound_to_tag = if status > 100 { msg.to().tag().map(str::to_string) } else { None };
        let buf: Bytes = msg.image().clone();

        if cancel_unheld {
            let dest = Toward::answer(dest);
            self.send_buffer((homes, home), msg.call_id().as_str(), &buf, dest).await;
            return buf;
        }

        let mut dest = Toward::answer(dest);
        let mut home = home;
        let mut in_txn = false;
        if let Some(id) = ServerTxnId::of_response(&msg) {
            if let Some((held, held_home)) = self.server(id).map(|t| (t.toward(), t.home)) {
                in_txn = true;
                dest = held.unwrap_or(dest);
                home = held_home;
                self.record_uas_tag(id, &msg);
                self.note_peer_bye(id, &msg);
                if let Some(txn) = self.server_mut(id) {
                    let is_final = status >= 200;
                    // Pin the UAS To-tag on the first >100 response (§17.2.1).
                    if txn.uas_to_tag.is_none() {
                        txn.uas_to_tag = outbound_to_tag;
                    }
                    txn.last_response = Some(buf.clone());
                    txn.last_response_status = Some(status);
                    txn.state = state_after(txn.kind, status);
                    // Free memory on completion — only lastResponse is needed
                    // for retransmit absorption.
                    if is_final {
                        txn.original_request = None;
                        drop_parked_487(txn);
                        let kind = txn.kind;
                        self.arm_final_hold(id, kind, status);
                    }
                }
            } else if status >= 300 && cseq_method == Method::Invite {
                // A non-2xx INVITE final no server transaction holds is
                // DROPPED: the transaction that admitted the INVITE — or its
                // seed (ADR-0014) — has either sent its one final and left, or
                // never existed here, and only it can run the Timer G ladder
                // the final owes. Counted, so a takeover that materialised
                // without a seed shows. Every other status on an unseen
                // transaction leaves raw.
                self.metrics
                    .server_final_unseen_branch
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return buf;
            }
        }

        if !in_txn && self.answers_statelessly(&cseq_method, true, answering) {
            self.send_uncounted((homes, home), &buf, dest).await;
        } else {
            self.send_buffer((homes, home), msg.call_id().as_str(), &buf, dest).await;
        }
        buf
    }

    /// Mark the server INVITE transaction `msg` answers as handing up the ACK
    /// of the non-2xx final `msg` is: its consumer may initiate its own
    /// INVITE on the dialog only once that ACK confirms the transaction
    /// (RFC 3261 §14.1 rule 2).
    pub(super) fn await_refusal_ack(&mut self, msg: &SipResponse) {
        let refusal = msg.status() >= 300 && *msg.cseq().method() == Method::Invite;
        let Some(id) = ServerTxnId::of_response(msg).filter(|_| refusal) else { return };
        if let Some(txn) = self.server_mut(id) {
            txn.hands_up_refusal_ack = true;
        }
    }

    /// Hand up `req`, received from `src` on `home` as `datagram`: the ACK that moved a
    /// server INVITE transaction from Completed to Confirmed, its final sent
    /// awaiting it ([`await_refusal_ack`](Self::await_refusal_ack)): the TU may
    /// initiate its own INVITE on the dialog from then on (RFC 3261 §14.1
    /// rule 2). The ACK of any other non-2xx final ends at its transaction.
    fn hand_up_refusal_ack(&mut self, req: SipRequest, arrival: Arrival, datagram: Bytes) {
        let event = self.upward(req, arrival, datagram);
        self.emit(event);
    }

    /// Park the Completed INVITE server txn `id` names in Confirmed for
    /// Timer I (RFC 3261 §17.2.1): the ACK ends Timer G, Timer I replaces
    /// Timer H, and the branch keeps absorbing ACK retransmissions and
    /// refusing a second final until Timer I deletes it. Its protocol
    /// obligation to the call is met, so it leaves the call's books now
    /// (ADR-0014).
    fn hold_for_timer_i(&mut self, id: ServerTxnId<'_>) {
        let Some(txn) = self.server_mut(id) else { return };
        let timer_g = txn.retransmit_key.take();
        txn.state = TxnState::Confirmed;
        txn.ladder = None;
        self.cancel_timer(timer_g);
        self.hold(TxnRef::Server(id), Hold::TimerI);
        self.detach_from_call(TxnRef::Server(id));
    }

    /// Arm a server txn's post-final timers (RFC 3261 §17.2): the Timer H/J
    /// hold, or Timer L for an INVITE Accepted on a 2xx (RFC 6026 §7.1), and
    /// for an INVITE answered non-2xx the Timer G ladder that re-sends the
    /// final to the transaction's destination (T1, then ×2 capped at T2)
    /// until the ACK or Timer H.
    /// The auto-100 already silenced the UAC's INVITE retransmit, so the
    /// passive replay-on-request-retransmit path never fires and a single
    /// dropped reject would otherwise wedge the caller for the full 32 s. 2xx
    /// is exempt (the TU owns §13.3.1.4 2xx retransmission); non-INVITE
    /// (Timer J) only absorbs, never retransmits. An unattributed transaction
    /// stops serving its call here (`layer::unattributed`).
    pub(super) fn arm_final_hold(&mut self, id: ServerTxnId<'_>, kind: TxnKind, status: u16) {
        self.unattributed_answered(id);
        self.hold(
            TxnRef::Server(id),
            match (kind, status) {
                (TxnKind::Invite, 200..=299) => Hold::TimerL,
                (TxnKind::Invite, _) => Hold::TimerH,
                (TxnKind::NonInvite, _) => Hold::TimerJ,
            },
        );
        let arm_timer_g = matches!(kind, TxnKind::Invite) && status >= 300;
        let home = self.server(id).map(|t| t.home).filter(|_| arm_timer_g);
        let armed = home
            .and_then(|home| self.ladder_on(home, Schedule::rfc(Class::InviteServerFinal)))
            .map(|(ladder, first)| (ladder, self.arm(Timer::ServerRetransmit(id.to_key()), first)));
        if let Some((ladder, g_key)) = armed {
            if let Some(txn) = self.server_mut(id) {
                txn.retransmit_key = Some(g_key);
                txn.ladder = Some(ladder);
            }
        }
    }

    /// Admit a request received from `src`, its datagram arrived at `arrived`:
    /// the receipt a transaction it opens states. A copy a transaction absorbs is
    /// matched as it arrived (§17.2.3 reads no `received`/`rport`); a request
    /// that goes on — handed to the TU, opening a transaction, a CANCEL, a
    /// refused INVITE — is first stamped with what the transport observed
    /// (RFC 3261 §18.2.1, RFC 3581 §4), once, so the TU, the transaction and
    /// every response composed from it read the stamped hop. The event still
    /// carries the datagram as it arrived. A copy whose transaction left
    /// within 64·T1 of its last copy meets that transaction's record
    /// (ADR-0063 §1): past the schedule it is absorbed, else the transaction
    /// it re-opens carries the count on. A request no transaction absorbed
    /// that rides the unattributed lane ([`lane_of`](Self::lane_of)) and
    /// finds it full is dropped before its copy record is read, before it is
    /// stamped or judged, and before any transaction opens. An out-of-dialog
    /// OPTIONS under `stateless_options` opens no transaction: a signed probe
    /// rides the keepalive lane, any other the lane its request names. An ACK a 2xx's
    /// Accepted transaction matches rides the event queue, and so does the
    /// ACK that confirms a non-2xx final its consumer sent awaiting that ACK
    /// (RFC 3261 §17.2.1): the TU may
    /// initiate its own INVITE on the dialog only from then on (§14.1 rule 2).
    /// Its copies in Confirmed, and the ACK of a non-2xx final its consumer
    /// sent awaiting no ACK, are absorbed. A request naming a transaction
    /// [another peer](Self::is_held_by_another_peer) opened meets none of this:
    /// it is refused on its own connection, an ACK dropped.
    pub(super) async fn handle_inbound_request(
        &mut self,
        homes: &Homes,
        req: SipRequest,
        (src, home): Arrival,
        arrived: Instant,
    ) {
        let datagram = req.image().clone();
        let Some(id) = ServerTxnId::of_request(&req) else {
            // No branch — pass through (pre-RFC 3261 UA).
            self.hand_up(req, (src, home), datagram);
            return;
        };

        if self.is_reliable(home) {
            let back = self.answered_at(&req, src, home);
            if self.is_held_by_another_peer(&req, back.back().as_deref(), home) {
                self.count_stray();
                self.owe_refusal(&req, (back, home), Dropped::OfAnotherPeer);
                return;
            }
        }

        // ── ACK ──────────────────────────────────────────────────────────────
        if req.method() == Method::Ack {
            if let Some(existing) = self.server_on(id, home) {
                if existing.kind == TxnKind::Invite {
                    match (existing.state, existing.last_response_status) {
                        // A retransmitted ACK in Confirmed — absorbed (§17.2.1).
                        (TxnState::Confirmed, _) => return,
                        (TxnState::Completed, Some(s)) if s >= 300 => {
                            let hands_up = existing.hands_up_refusal_ack;
                            self.hold_for_timer_i(id);
                            if hands_up {
                                self.hand_up_refusal_ack(req, (src, home), datagram);
                            }
                            return;
                        }
                        // An ACK for the 2xx (RFC 6026 §8.7): passed up, every
                        // copy; the transaction stays Accepted for Timer L.
                        (TxnState::Accepted, _) => {
                            self.detach_from_call(TxnRef::Server(id));
                            let event = self.upward(req, (src, home), datagram);
                            self.emit(event);
                            return;
                        }
                        _ => {}
                    }
                }
            }
            // ACK with no matching server txn. One without a To-tag answers
            // no dialog and one acknowledging this layer's own refusal or
            // parse-refusal 400 ends here; a 2xx ACK always has a To-tag and
            // passes through.
            if req.to().tag().is_none()
                || self.acknowledges_refusal(&req)
                || self.acknowledges_parse_refusal(&req)
            {
                return;
            }
            self.hand_up(req, (src, home), datagram);
            return;
        }

        // ── CANCEL ─────────────────────────────────────────────────────────────
        if req.method() == Method::Cancel {
            let cancel = self.stamp(req, src, home).request;
            Box::pin(self.handle_cancel(homes, cancel, (src, home), Some(datagram))).await;
            return;
        }

        // ── Duplicate detection for other requests ─────────────────────────────
        if self.replay_cached(homes, &req, (src, home)).await {
            return;
        }

        let lane = self.lane_of(&req);
        if !self.lane_has_room(lane) {
            let back = self.answered_at(&req, src, home);
            self.owe_refusal(&req, (back, home), Dropped::NoRoom);
            return;
        }
        if self.answers_statelessly(req.method(), req.to().tag().is_none(), home) {
            let event = self.upward(req, (src, home), datagram);
            self.emit_on(lane, event);
            return;
        }
        let retired = self.retired_copy(&req, home);
        if matches!(retired, Retired::Absorbed) {
            return;
        }

        // New-call admission sits above this layer (ADR-0037). This layer
        // refuses, before any 100 Trying or transaction exists, a copy of an
        // INVITE the node already refused, an INVITE its deferred backlog has
        // no room for, and one its new-call gate refuses, on the consumer's
        // switch or the queue's age; it admits every other INVITE, and every
        // other request its event queue takes (below).
        let kind =
            if req.method() == Method::Invite { TxnKind::Invite } else { TxnKind::NonInvite };
        let is_invite = matches!(kind, TxnKind::Invite);
        // Every response of the transaction leaves to one address: its
        // request's stamped response target (§18.2.2), fixed now.
        let toward = self.answered_at(&req, src, home);
        let Received { request: req, destination, .. } = self.stamp(req, src, home);
        let Some(id) = ServerTxnId::of_request(&req) else { return };
        let continued = matches!(retired, Retired::Reopens(_));
        let copies = opening_copies(req.method(), retired);
        if is_invite {
            match self.judge_new_invite((homes, home), &req, toward.clone()).await {
                NewInvite::Refused => return,
                NewInvite::Admitted { held } => self.done.held = held,
            }
        }

        // ── New server transaction ─────────────────────────────────────────────

        let call_ref = self.believed_call_ref(&req);
        let unattributed = call_ref.is_none() && req.to().tag().is_some();
        let bound_at_opening = is_invite && self.trying_bound_at_opening(&req);

        let head = NewTransaction {
            id: TxnId::Server(id.to_key()),
            kind,
            method: req.method().clone(),
            cseq: req.cseq().seq(),
            call_id: req.call_id().as_str().to_string(),
            from_tag: req.from().tag().unwrap_or_default().to_string(),
            original_request: (is_invite || self.is_reliable(home)).then(|| req.clone()),
            call_ref,
            leg_id: None,
            incarnation_mark: None,
            state: TxnState::Trying,
            destination: Some(destination),
            home,
        };
        let zone = self.zone.clone();
        self.open_txn_with(head, |txn| {
            txn.back = toward.back();
            txn.zone = zone;
            txn.copies = Some(copies);
            txn.arrived_at = arrived;
        });
        let held = self.done.held.take();
        if let Some(txn) = self.server_mut(id) {
            txn.held = held;
        }
        if unattributed {
            self.unattributed.opened(req.call_id().as_str(), id.to_key());
        }

        // An INVITE's first provisional is its consumer's to release, or this
        // layer's at the §17.2.1 bound (`layer::trying`).
        let opened = self.server(id).map(|t| t.created_at);
        if let (true, Some(opened)) = (bound_at_opening, opened) {
            self.arm_trying_bound(id.to_key(), opened);
        }

        let forgettable = (!is_invite || lane == Lane::Unattributed).then(|| id.to_key());
        let event = TransactionEvent::Message {
            message: Box::new(SipMessage::Request(req)),
            src,
            home,
            matched_client_txn: false,
            sent_for: None,
            datagram,
            peer: self.sender.clone(),
            zone: self.zone.clone(),
            opened_at: Some(arrived),
        };
        self.hand_up_opened(event, lane, forgettable, continued);
    }

    /// Hand the request a new server transaction opened on up as `event`, on
    /// `lane`. `forgettable` names a transaction whose event may be lost: one
    /// the lane drops is not admitted but forgotten, so the UAC's copy (Timer
    /// E, §17.1.2.2, or Timer A, §17.1.1.2) is admitted afresh rather than
    /// absorbed unanswered, and on a connection refused. That is a non-INVITE's, and an
    /// INVITE's on the unattributed lane, which found room before its
    /// transaction opened. An INVITE's on the event queue (`None`) is never
    /// dropped: its transaction absorbs its copies, so it is the consumer's
    /// only notice of the call.
    fn hand_up_opened(
        &mut self,
        event: TransactionEvent,
        lane: Lane,
        forgettable: Option<ServerTxnKey>,
        continued: bool,
    ) {
        match forgettable {
            None => self.emit_critical(event),
            Some(key) => {
                if !self.emit_on(lane, event) {
                    self.owe_refusal_of(key.id(), Dropped::NoRoom);
                    self.forget_unqueued(key.id(), continued);
                }
            }
        }
    }

    /// `req`, received from `src` on `home`, stamped on receipt
    /// ([`received`](Self::received));
    /// a stamp the render cannot write is counted.
    fn stamp(&self, req: SipRequest, src: SocketAddr, home: HomeId) -> Received {
        let received = self.received(req, src, home);
        if received.stamp == Stamp::Unwritten {
            self.metrics.via_stamps_unwritten.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        received
    }

    /// Hand `req`, received as `datagram` where `arrival` says, to the TU with
    /// no transaction, stamped on receipt, on its lane
    /// ([`lane_of`](Self::lane_of)). `false` when the lane dropped it.
    fn hand_up(&mut self, req: SipRequest, arrival: Arrival, datagram: Bytes) -> bool {
        let lane = self.lane_of(&req);
        let event = self.upward(req, arrival, datagram);
        self.emit_on(lane, event)
    }

    /// The event passing `req`, received from `src` on `home` as `datagram`,
    /// up to the consumer, its top Via stamped (RFC 3261 §18.2.1).
    fn upward(&self, req: SipRequest, (src, home): Arrival, datagram: Bytes) -> TransactionEvent {
        let req = self.stamp(req, src, home).request;
        TransactionEvent::Message {
            message: Box::new(SipMessage::Request(req)),
            src,
            home,
            matched_client_txn: false,
            sent_for: None,
            datagram,
            peer: self.sender.clone(),
            zone: self.zone.clone(),
            opened_at: None,
        }
    }

    /// The call the Request-URI of `req` states, `None` where an authenticated peer
    /// or one of a trust zone states it: the consumer attributes the transaction once it
    /// judged that word.
    fn believed_call_ref(&self, req: &SipRequest) -> Option<String> {
        let is_unjudged = self.sender.is_none() && self.zone.is_none();
        is_unjudged.then(|| extract_ruri_call_ref(req)).flatten()
    }

    /// Whether the transaction `req` names, or for a CANCEL that of the INVITE it
    /// names, is here, opened on `home` by another authenticated peer than `asker`'s.
    /// What names no peer, a datagram or a transaction rebuilt from a record, is
    /// nobody's; the peers of two homes are not told apart. Neither is a transaction of a
    /// trust zone anybody's but that zone's, a sender of no known zone included.
    fn is_held_by_another_peer(
        &self,
        req: &SipRequest,
        asker: Option<&Back>,
        home: HomeId,
    ) -> bool {
        let asker = asker.filter(|asker| asker.is_of_a_known_peer());
        if asker.is_none() && !self.is_reliable(home) {
            return false;
        }
        let is_elsewhere = |txn: &Transaction| txn.zone.is_some() && txn.zone != self.zone;
        let is_anothers = |txn: &Transaction| {
            let both = txn.back.as_deref().zip(asker);
            both.is_some_and(|(own, by)| own.is_of_a_known_peer() && !own.is_of_the_peer_of(by))
        };
        let holds = |id: ServerTxnId<'_>| {
            let holder = self.server_on(id, home);
            holder.is_some_and(|txn| is_anothers(txn) || is_elsewhere(txn))
        };
        let is_cancel = req.method() == Method::Cancel;
        let cancelled = ServerTxnId::cancelled_invite(req.top_via()).filter(|_| is_cancel);
        ServerTxnId::of_request(req).into_iter().chain(cancelled).any(holds)
    }

    /// The retransmission path (RFC 3261 §17.2.1): a request a server
    /// transaction matches (§17.2.3) draws that transaction's cached
    /// response — a repeat no timer paced, counted as `trigger` under the
    /// request's method and the response's status — on the RFC schedule
    /// (ADR-0063 §1, [`request_copy_owed`](Self::request_copy_owed)): a copy
    /// past it is absorbed. An Accepted INVITE absorbs every copy (RFC 6026
    /// §7.1) but the first an Accepted seed meets before its 2xx left this
    /// node, which draws that 2xx. A seed `Proceeding` with no response yet
    /// (ADR-0014) owes a 100 Trying, composed from `req`, sent and cached. A
    /// non-INVITE transaction still awaiting its first response sends
    /// nothing: its request is the consumer's to answer.
    /// A copy the event queue drops, or the consumer discards before handling
    /// it ([`TransactionLayer::forget_unanswered`](crate::TransactionLayer::forget_unanswered)),
    /// leaves no transaction behind. What it sends leaves from the
    /// transaction's home to the destination the transaction holds, else to
    /// the copy's response target (§18.2.2). A copy arriving on another home
    /// than its transaction's is dropped and counted, answered never and
    /// spending nothing of the copy schedule (ADR-0079).
    /// `true` when a transaction absorbed or dropped the request, `false`
    /// when none matches it or the branch is empty.
    pub(super) async fn replay_cached(
        &mut self,
        homes: &Homes,
        req: &SipRequest,
        (src, home): Arrival,
    ) -> bool {
        let Some(id) = ServerTxnId::of_request(req) else { return false };
        if homes.count() > 1 && self.server(id).is_some_and(|t| t.home != home) {
            self.metrics.copies_off_home.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return true;
        }
        // A copy of an INVITE whose CANCEL's answers are still held: they
        // answer it.
        if self.holds_cancel(id) {
            return true;
        }
        let Some(existing) = self.server(id) else { return false };
        if existing.state == TxnState::Accepted && !existing.unsent_2xx {
            self.absorb_request_copy(id);
            return true;
        }
        if !self.request_copy_owed(id) {
            return true;
        }
        let Some(existing) = self.server_mut(id) else { return true };
        existing.unsent_2xx = false;
        let replay = existing
            .last_response
            .clone()
            .zip(existing.last_response_status)
            .map(|(cached, status)| (cached, status, existing.method.clone()));
        let owes_trying =
            existing.kind == TxnKind::Invite && existing.state == TxnState::Proceeding;
        let homed = (homes, existing.home);
        let held = existing.toward();
        let dest = held.unwrap_or_else(|| self.answered_at(req, src, home));
        match replay {
            Some((cached, status, method)) => {
                self.send_buffer(homed, req.call_id().as_str(), &cached, dest).await;
                self.metrics.retransmits.record_trigger(&method, status);
            }
            None if owes_trying => {
                // The 100 answers the copy (its Timestamp, §8.2.6.1), stamped
                // on receipt.
                let request = self.stamp(req.clone(), src, home).request;
                let opts = GenerateResponseOpts::default();
                let Ok(trying) = generate_response(&request, 100, "Trying", &opts) else {
                    return true;
                };
                let trying_buf = trying.image().clone();
                self.send_buffer(homed, req.call_id().as_str(), &trying_buf, dest).await;
                if let Some(txn) = self.server_mut(id) {
                    txn.last_response = Some(trying_buf);
                    txn.last_response_status = Some(100);
                }
            }
            None => {}
        }
        true
    }

    /// The To-tag the server INVITE txn `id` names has bound
    /// (`Transaction::bound_to_tag`), pinned now where none was yet: a request
    /// that named the dialog is answered under its own To-tag (RFC 3261
    /// §8.2.6.2), any other under a fresh one.
    pub(super) fn uas_to_tag_of(&mut self, id: ServerTxnId<'_>) -> Option<String> {
        let known = self.server(id).and_then(|t| t.bound_to_tag().map(str::to_string));
        if known.is_some() {
            return known;
        }
        let requested = self
            .server(id)
            .and_then(|t| t.original_request.as_ref())
            .and_then(|r| r.to().tag().map(str::to_string));
        let pinned = requested.unwrap_or_else(|| self.id_gen.new_tag());
        if let Some(txn) = self.server_mut(id) {
            txn.uas_to_tag = Some(pinned.clone());
        }
        Some(pinned)
    }
}

/// The 487 `txn`, an INVITE left open by its CANCEL, keeps for its consumer's
/// release is no longer owed once the INVITE takes a final of its own: dropped,
/// so no release and no leaving sends a second final (RFC 3261 §17.2.1). The
/// CANCEL's 200 still held stays owed.
fn drop_parked_487(txn: &mut super::txn::Transaction) {
    if let Some(held) = txn.unsent_cancel.as_mut().filter(|u| u.invite_open) {
        held.terminated = None;
    }
}

/// The state a server transaction of `kind` enters on sending a response of
/// `status`: Proceeding on a provisional, Accepted on an INVITE's 2xx
/// (RFC 6026 §7.1), Completed on any other final (RFC 3261 §17.2).
fn state_after(kind: TxnKind, status: u16) -> TxnState {
    match (kind, status) {
        (_, ..=199) => TxnState::Proceeding,
        (TxnKind::Invite, 200..=299) => TxnState::Accepted,
        _ => TxnState::Completed,
    }
}

/// The call a new server transaction is attributed to as it opens: the
/// Request-URI `callRef` param, URL-decoded (the B2BUA's `build_call_contact`
/// percent-encodes it), matched case-insensitively (RFC 3261 §19.1.1); the
/// key the router resolves on when it is there. An in-dialog request whose
/// remote target is the B2BUA's Contact carries it. `None` for an
/// out-of-dialog request and for one an element rewrote the Request-URI of:
/// the router attributes the latter once it finds the call by dialog identity
/// ([`TransactionLayer::attach_server_to_call`](crate::TransactionLayer::attach_server_to_call)),
/// and until then the self-release count of a call naming its Call-ID counts
/// it (`layer::unattributed`). The attribution is what the self-release count
/// (ADR-0014) and a release's forget and answer read.
fn extract_ruri_call_ref(req: &SipRequest) -> Option<String> {
    req.request_uri().param("callRef").and_then(ParamValue::as_str).map(decode_param)
}
