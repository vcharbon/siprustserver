//! RFC 3261 §17.1 client (UAC) transactions: creation on `send_request`
//! (CANCEL/ACK build no txn — they reuse their INVITE's branch; a CANCEL for a
//! response-less INVITE txn is held until the first provisional, §9.1, and
//! once on the wire retransmits on its own Timer-E ladder as a sub-state of the INVITE
//! txn, §17.1.2.2, both `layer::client_cancel`'s; an ACK goes raw and rides no
//! timer, §13.2.2.4),
//! Timer A/E retransmission, inbound-response matching (including the
//! non-2xx auto-ACK + Timer D hold); the give-up on Timer B/F or the INVITE
//! bound is `layer::client_give_up`'s, the RFC 6026 Accepted
//! hold after a 2xx is `layer::accepted`'s, a non-INVITE holds its final for
//! Timer K here (§17.1.2.2), the orphaning of a released
//! call's transactions `layer::orphan`'s (ADR-0034). The
//! server (UAS) side does NOT live here — see `layer::server`; a client INVITE
//! rebuilt from a record is `layer::seed`'s.

use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;

use bytes::Bytes;
use call::{TxnKind, TxnTimeoutKind};
use sip_message::serializer::{render, write_request_line};
use sip_message::{Method, SipMessage, SipRequest, SipResponse};

use crate::event::ClientTransactionHandle;
use crate::metrics::method_slot;
use crate::timers::{ms, TIMER_B};
use sip_retransmit::{Class, Ladder, Schedule};

use super::home::{Arrival, HomeId, Homes};
use super::lifetime::Hold;
use super::next_hop::NextHop;
use super::owner::Owner;
use super::txn::{CancelWire, HeldCancel, NewTransaction, Timer, TxnId, TxnRef, TxnState};
use super::via_marks::{extract_via_custom_params, ViaMarks};

impl Owner {
    /// Send `msg` from `home` to `dest`, opening its client transaction on
    /// `home`; a CANCEL parked on a live client INVITE transaction leaves from
    /// that transaction's home instead (RFC 3261 §9.1), and so does the TU's
    /// ACK of the 2xx an Accepted INVITE client transaction took (§13.2.2.4). Both
    /// go to that transaction's peer.
    pub(super) async fn do_send_request(
        &mut self,
        (homes, home): (&Homes, HomeId),
        msg: SipRequest,
        hop: NextHop,
        txn_type: TxnKind,
    ) -> ClientTransactionHandle {
        let dest = hop.address;
        let buf =
            Bytes::from(render(msg.headers(), msg.body(), |out| write_request_line(out, &msg)));

        // CANCEL and ACK deliberately REUSE the branch of the request they relate
        // to (RFC 3261 §9.1 / §13.2.2.4). The client map is keyed by branch, so
        // creating a client transaction for them here would DISPLACE the live INVITE
        // client txn at that shared branch — and the txn could never complete anyway
        // (CANCEL responses are passed through, an ACK elicits none). Send them raw
        // without creating a map entry. This closes the branch-collision foot-gun at
        // its source, so the branch-only key never has to disambiguate by method.
        if msg.method() == Method::Cancel || msg.method() == Method::Ack {
            // RFC 3261 §9.1 (ADR-0058 X1): a CANCEL for an INVITE client txn that
            // has received NO response is held on the txn and flushed on the
            // first provisional (`handle_inbound_response`) — before one, a UAS
            // that has not built the server txn answers it 481 while Timer A
            // keeps ringing. A branch that never draws a provisional never sees
            // it: the INVITE ends at Timer B. A final taking the txn first clears
            // it unsent (§9.2). A CANCEL whose txn took its final (Completed,
            // Accepted) or is gone is suppressed outright: it has no effect on
            // an answered request (§9.1/§9.2).
            #[derive(PartialEq)]
            enum CancelGate {
                Hold,
                Suppress,
                Send,
            }
            let gate = if msg.method() == Method::Cancel {
                match msg.top_via().branch().and_then(|b| self.clients.get(b)) {
                    Some(t) if t.kind == TxnKind::Invite && t.state.is_active() => match t.state {
                        TxnState::Trying => CancelGate::Hold,
                        _ => CancelGate::Send,
                    },
                    _ => CancelGate::Suppress,
                }
            } else {
                CancelGate::Send
            };
            match gate {
                CancelGate::Hold => {
                    let branch_key = msg.top_via().branch().unwrap_or_default();
                    if let Some(txn) = self.clients.get_mut(branch_key) {
                        // A newer CANCEL supersedes a still-held one — count the displaced
                        // (never-sent) datagram so held == flushed + dropped.
                        if txn
                            .held_cancel
                            .replace(HeldCancel::new(buf, dest, CancelWire::Held))
                            .is_some()
                        {
                            self.metrics
                                .held_cancels_dropped
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    self.metrics.cancels_held.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    self.release_seed_resend(branch_key);
                }
                CancelGate::Suppress => {
                    self.metrics
                        .cancels_suppressed_on_final
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                CancelGate::Send => {
                    // A CANCEL reaching the wire on a live client INVITE txn is
                    // parked on it (superseding: the newest CANCEL is what the
                    // ladder replays) and
                    // gets the Timer-E ladder (§17.1.2.2). An ACK is always raw
                    // (§13.2.2.4 — no timer of its own).
                    let park = if msg.method() == Method::Cancel {
                        msg.top_via().branch().filter(|b| {
                            self.clients
                                .get(b)
                                .is_some_and(|t| t.kind == TxnKind::Invite && t.state.is_active())
                        })
                    } else {
                        None
                    };
                    let arm = park.map(str::to_string);
                    let mut first_on_given_up = false;
                    let mut leaves_from = home;
                    if let Some(t) = park.and_then(|b| self.clients.get_mut(b)) {
                        leaves_from = t.home;
                        first_on_given_up = t.lifetime.gave_up()
                            && t.held_cancel.as_ref().is_none_or(|h| h.wire == CancelWire::Held);
                        match t.held_cancel.as_mut() {
                            Some(h) => {
                                h.buf = buf.clone();
                                h.dest = dest;
                            }
                            None => {
                                t.held_cancel =
                                    Some(HeldCancel::new(buf.clone(), dest, CancelWire::Sent));
                            }
                        }
                    }
                    let acknowledged = (msg.method() == Method::Ack)
                        .then(|| self.acknowledged_by_tu(&msg))
                        .flatten();
                    if let Some((_, acked_on)) = &acknowledged {
                        leaves_from = *acked_on;
                    }
                    let its = acknowledged.as_ref().map(|(branch, _)| branch.as_str()).or(park);
                    let hop = self.hop_of(msg.method(), its, &hop);
                    self.send_buffer((homes, leaves_from), msg.call_id().as_str(), &buf, hop).await;
                    if let Some((branch, _)) = acknowledged {
                        self.note_tu_ack(&branch, &msg, (&buf, dest));
                    }
                    if let Some(branch) = arm {
                        self.arm_cancel_timers(&branch);
                        if first_on_given_up {
                            self.hold(TxnRef::Client(&branch), Hold::GaveUp);
                        }
                    }
                }
            }
            let branch = msg.top_via().branch().unwrap_or_default().to_string();
            return match txn_type {
                TxnKind::Invite => ClientTransactionHandle::Invite {
                    branch,
                    original_invite: msg,
                    destination: dest,
                },
                TxnKind::NonInvite => ClientTransactionHandle::NonInvite {
                    branch,
                    original_request: msg,
                    destination: dest,
                },
            };
        }

        let branch = msg
            .top_via()
            .branch()
            .filter(|b| !b.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.id_gen.new_branch());
        let ViaMarks { call_ref, leg_id, incarnation_mark } = extract_via_custom_params(&msg);
        self.note_dialog_cseq(call_ref.as_deref(), &msg);

        // Opened after the send, so `created_at` (the bound's origin) follows it.
        let hop = hop.known_from(homes, home);
        self.send_buffer((homes, home), msg.call_id().as_str(), &buf, hop.clone()).await;
        let head = NewTransaction {
            id: TxnId::Client(branch.clone()),
            kind: txn_type,
            method: msg.method().clone(),
            cseq: msg.cseq().seq(),
            call_id: msg.call_id().as_str().to_string(),
            from_tag: msg.from().tag().unwrap_or_default().to_string(),
            original_request: matches!(txn_type, TxnKind::Invite).then(|| msg.clone()),
            call_ref,
            leg_id,
            incarnation_mark,
            state: TxnState::Trying,
            destination: Some(dest),
            home,
        };
        self.open_txn_with(head, |txn| {
            txn.peer = hop.peer;
            txn.zone = hop.zone;
        });
        let (max_ms, timeout_kind) = self.client_timeout(txn_type, &msg);
        self.start_client_retransmit(&branch, buf, dest, max_ms, timeout_kind);
        if txn_type == TxnKind::Invite {
            self.arm_first_response(&branch, &msg, max_ms, 0);
        }

        match txn_type {
            TxnKind::Invite => {
                ClientTransactionHandle::Invite { branch, original_invite: msg, destination: dest }
            }
            TxnKind::NonInvite => ClientTransactionHandle::NonInvite {
                branch,
                original_request: msg,
                destination: dest,
            },
        }
    }

    pub(super) fn start_client_retransmit(
        &mut self,
        branch: &str,
        buf: Bytes,
        dest: SocketAddr,
        max_ms: u64,
        timeout_kind: TxnTimeoutKind,
    ) {
        let Some((class, home)) = self.clients.get(branch).map(|t| match t.kind {
            TxnKind::Invite => (Class::InviteClient, t.home),
            TxnKind::NonInvite => (Class::NonInviteClient, t.home),
        }) else {
            return;
        };
        // Retransmission stops at the give-up, and at Timer B (RFC 3261
        // §17.1.1.2) even when the give-up timer runs longer: a raised
        // initial-INVITE bound extends the wait for a response, never the
        // retransmit storm.
        let schedule = Schedule::rfc(class).with_give_up(ms(max_ms.min(TIMER_B)));
        let (ladder, first) = self.ladder_on(home, schedule).unzip();
        let r_key = first.map(|at| self.arm(Timer::ClientRetransmit(branch.to_string()), at));
        let t_key = self.arm(Timer::ClientTimeout(branch.to_string()), ms(max_ms));
        if let Some(txn) = self.clients.get_mut(branch) {
            txn.retransmit_key = r_key;
            txn.timeout_key = Some(t_key);
            txn.retransmit_buf = Some(buf);
            txn.ladder = ladder;
            txn.timeout_kind = timeout_kind;
            txn.destination = Some(dest);
        }
    }

    pub(super) async fn fire_retransmit(&mut self, homes: &Homes, branch: &str) {
        let (buf, dest, proceeding, paced_by, (call_id, home)) = match self.clients.get(branch) {
            Some(t) if t.state.is_active() => match (&t.retransmit_buf, t.destination) {
                (Some(buf), Some(dest)) => (
                    buf.clone(),
                    t.hop(dest),
                    t.kind == TxnKind::NonInvite && t.state == TxnState::Proceeding,
                    t.ladder
                        .as_ref()
                        .and_then(Ladder::class)
                        .map(|class| (class, method_slot(&t.method))),
                    (t.call_id.clone(), t.home),
                ),
                _ => return,
            },
            _ => return, // completed/terminated/gone — stop retransmitting
        };

        self.send_buffer((homes, home), &call_id, &buf, dest).await;
        // Counted under the class that paced THIS rung: the first fire to land
        // in Proceeding was armed by the Trying ladder, and only the next is
        // the flat-T2 class's.
        if let Some((class, slot)) = paced_by {
            self.metrics.retransmits.record_request(class, slot);
        }

        // A non-INVITE that has reached Proceeding re-arms at exactly T2 from
        // here on (§17.1.2.2 — the provisional itself never touches the pending
        // timer, so the new pace takes effect on the first fire after it).
        let rearm = match self.clients.get_mut(branch).and_then(|t| t.ladder.as_mut()) {
            Some(ladder) => {
                if proceeding {
                    ladder.retarget(Class::NonInviteProceeding);
                }
                ladder.advance()
            }
            None => return,
        };
        if let Some(next_interval) = rearm {
            let key = self.arm(Timer::ClientRetransmit(branch.to_string()), next_interval);
            if let Some(txn) = self.clients.get_mut(branch) {
                txn.retransmit_key = Some(key);
            }
        }
    }

    /// Move the client INVITE txn at `branch` to Completed on its first
    /// non-2xx final: every timer it was running stops, a CANCEL still parked
    /// on it is moot (the UAS answered — §9.2; counted dropped only if it
    /// never reached the wire), and Timer D holds it to re-ACK repeats and
    /// absorb any 1xx, which reaches no TU (RFC 3261 §17.1.1.2), from this
    /// final.
    pub(super) fn complete_non_2xx(&mut self, branch: &str) {
        let (r, t, cr) = match self.clients.get_mut(branch) {
            Some(txn) => {
                self.done.finished = true;
                txn.state = TxnState::Completed;
                if txn.held_cancel.take().is_some_and(|h| h.wire == CancelWire::Held) {
                    self.metrics
                        .held_cancels_dropped
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                (
                    txn.retransmit_key.take(),
                    txn.timeout_key.take(),
                    txn.cancel_retransmit_key.take(),
                )
            }
            None => (None, None, None),
        };
        self.cancel_timer(r);
        self.cancel_timer(t);
        self.cancel_timer(cr);
        self.hold(TxnRef::Client(branch), Hold::TimerD);
    }

    /// Move the client non-INVITE txn at `branch` to Completed on its final
    /// (RFC 3261 §17.1.2.2): Timers E and F stop, the image they re-sent goes,
    /// Timer K holds it from this final to absorb whatever else answers the
    /// request, and it leaves its call's books ([`Owner::settle`]). Handing the
    /// final up is the caller's: an orphan's has no consumer.
    fn complete_non_invite(&mut self, branch: &str) {
        let Some(txn) = self.clients.get_mut(branch) else { return };
        self.done.finished = true;
        txn.state = TxnState::Completed;
        txn.retransmit_buf = None;
        txn.ladder = None;
        let (retransmit, timeout) = (txn.retransmit_key.take(), txn.timeout_key.take());
        self.cancel_timer(retransmit);
        self.cancel_timer(timeout);
        self.hold(TxnRef::Client(branch), Hold::TimerK);
        self.settle(branch);
    }

    /// Absorb a 2xx to `method` on the client txn at `branch` when that txn
    /// owes it nothing ([`Transaction::owes_2xx_nothing`](super::txn::Transaction::owes_2xx_nothing)):
    /// no ACK, no state change, nothing handed up, counted. Whether it did.
    fn absorb_unowed_2xx(&mut self, branch: &str, method: &Method) -> bool {
        let unowed =
            self.clients.get(branch).is_some_and(|t| t.method == *method && t.owes_2xx_nothing());
        if unowed {
            self.metrics.late_2xx_dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        unowed
    }

    /// Whether `resp` answers an INVITE whose client transaction this layer
    /// does not hold.
    fn is_unopened_invite_response(&self, resp: &SipResponse) -> bool {
        *resp.cseq().method() == Method::Invite
            && resp.top_via().branch().is_some_and(|b| !self.clients.contains_key(b))
    }

    pub(super) async fn handle_inbound_response(
        &mut self,
        homes: &Homes,
        resp: SipResponse,
        arrival: Arrival,
    ) {
        if self.is_told_unreached {
            return self.take_unreached(homes, resp).await;
        }
        self.inbound_response(homes, resp, arrival, false).await;
    }

    /// The inbound-response FSM step. Returns whether a client transaction
    /// took the response. `reoffer` is the consumer handing back a datagram it
    /// already holds (`TransactionLayer::reoffer`): the matched paths run and
    /// emit exactly as on first arrival, while a miss emits nothing — the
    /// consumer keeps the copy it has.
    pub(super) async fn inbound_response(
        &mut self,
        homes: &Homes,
        resp: SipResponse,
        arrival: Arrival,
        reoffer: bool,
    ) -> bool {
        let top_via = resp.top_via();
        let branch = top_via.branch().unwrap_or_default();
        self.heard_from(branch);

        // 100 Trying: absorb after nudging the matching client txn's state. An
        // INVITE client stops retransmitting on a provisional (§17.1.1.2); a
        // non-INVITE client KEEPS retransmitting at T2 in Proceeding (§17.1.2.2),
        // so leave its timer running.
        if resp.status() == 100 {
            let mut matched = false;
            if !branch.is_empty() {
                // Like the 1xx>100 path: a late 100 must not downgrade a txn
                // that already took its final (Completed holds for Timer D,
                // Accepted for Timer M).
                let (key, flush) = match self.clients.get_mut(branch) {
                    Some(txn) if txn.method == *resp.cseq().method() && txn.state.is_active() => {
                        txn.state = TxnState::Proceeding;
                        (
                            (txn.kind == TxnKind::Invite)
                                .then(|| txn.retransmit_key.take())
                                .flatten(),
                            true,
                        )
                    }
                    _ => (None, false),
                };
                self.cancel_timer(key);
                if flush {
                    matched = true;
                    self.rearm_invite_bound(branch);
                    self.flush_cancel_on_provisional(homes, branch).await;
                }
            }
            if !reoffer && self.is_unopened_invite_response(&resp) {
                let event = self.response_event(resp, arrival, (false, None));
                self.emit(event);
            }
            return matched;
        }

        let mut matched_client_txn = false;
        let mut sent_for = None;
        if !branch.is_empty() {
            // CANCEL responses reuse the INVITE branch — never match them to the
            // INVITE client txn (would tear it down on the 200 and miss the 487).
            // They DO end the CANCEL sub-state: the ladder stops and the parked
            // datagram is dropped (the UAS matched the CANCEL — nothing further
            // is owed). A never-sent held CANCEL
            // cannot have drawn a response, so only on-wire state clears here.
            if resp.cseq().method() == Method::Cancel {
                let key = match self.clients.get_mut(branch) {
                    Some(t)
                        if t.kind == TxnKind::Invite
                            && t.held_cancel
                                .as_ref()
                                .is_some_and(|h| h.wire != CancelWire::Held) =>
                    {
                        t.held_cancel = None;
                        t.cancel_retransmit_key.take()
                    }
                    _ => None,
                };
                self.cancel_timer(key);
                if !reoffer {
                    let event = self.response_event(resp, arrival, (false, None));
                    self.emit(event);
                }
                return false;
            }

            // Snapshot what we need before mutating. The branch and the CSeq
            // method match (RFC 3261 §17.1.3): the branch is unguessable, and
            // the source goes unchecked (ADR-0007). A 2xx on an Accepted txn its
            // call holds goes to the TU, which owns each ACK, matched to none.
            let is_2xx = (200..300).contains(&resp.status());
            if is_2xx && self.absorb_unowed_2xx(branch, resp.cseq().method()) {
                return true;
            }
            let client_match = self
                .clients
                .get(branch)
                .filter(|t| t.method == *resp.cseq().method())
                .filter(|t| t.state != TxnState::Accepted || t.orphaned || !is_2xx)
                .map(|t| {
                    let to = (t.destination.map(|at| t.answered_hop(at)), t.home);
                    (t.kind, t.state, t.original_request.clone(), to, t.orphaned)
                });
            matched_client_txn = client_match.is_some();
            sent_for = client_match.as_ref().and_then(|_| self.sent_for(branch));

            if let Some((kind, state, original_request, destination, orphaned)) = client_match {
                if state == TxnState::Accepted {
                    if is_2xx && self.final_copy_owed(branch, resp.to().tag(), resp.status()) {
                        self.release_2xx(homes, branch, &resp).await;
                    }
                    if orphaned || !super::accepted::is_reliable_provisional(&resp) {
                        return true;
                    }
                    self.note_reliable_offer(branch, &resp);
                }
                let absorbed_in_completed = state == TxnState::Completed
                    && (resp.status() < 200 || kind == TxnKind::NonInvite);
                if absorbed_in_completed {
                    return true;
                }
                if resp.status() < 200 {
                    if state.is_active() {
                        let key = match self.clients.get_mut(branch) {
                            Some(txn) => {
                                txn.state = TxnState::Proceeding;
                                txn.past_trying = true;
                                (kind == TxnKind::Invite)
                                    .then(|| txn.retransmit_key.take())
                                    .flatten()
                            }
                            None => None,
                        };
                        self.cancel_timer(key);
                        if kind == TxnKind::Invite {
                            self.note_reliable_offer(branch, &resp);
                        }
                        self.rearm_invite_bound(branch);
                        self.flush_cancel_on_provisional(homes, branch).await;
                    }
                } else if kind == TxnKind::Invite && resp.status() >= 300 {
                    let txn = (state, orphaned, original_request, destination);
                    let branch = branch.to_string();
                    self.take_non_2xx_final(homes, &branch, resp, arrival, txn).await;
                    return true;
                } else if kind == TxnKind::Invite {
                    // A 2xx INVITE final: Accepted until Timer M (RFC 6026
                    // §7.2). The TU ACKs it end to end; to an orphaned INVITE,
                    // whose UAC core is gone (§13.2.2.4), the layer does.
                    if orphaned {
                        self.accept_orphaned_2xx(homes, branch, &resp).await;
                        return true;
                    }
                    self.accept_2xx(branch, &resp);
                    // Critical: the transaction's only delivery of its final.
                    let event = self.response_event(resp, arrival, (matched_client_txn, sent_for));
                    self.emit_critical(event);
                    return true;
                } else {
                    self.complete_non_invite(branch);
                    if orphaned {
                        return true;
                    }
                    let event = self.response_event(resp, arrival, (matched_client_txn, sent_for));
                    self.emit_critical(event);
                    return true;
                }
            }
            // (a response matching no client txn — pass through)
        }

        // Provisionals and unmatched responses are protocol-redelivered → lossy.
        // A re-offered miss stays with the consumer that holds it; an orphaned
        // transaction's provisional has no consumer at all.
        let orphaned = self.clients.get(branch).is_some_and(|t| t.orphaned);
        if (matched_client_txn && !orphaned) || !reoffer {
            let event = self.response_event(resp, arrival, (matched_client_txn, sent_for));
            self.emit(event);
        }
        matched_client_txn
    }

    /// Whether `message` is a response that arrived on `home`, a home of another realm
    /// than its client transaction's, counted when it is; asked only of a
    /// layer of several homes, so one of a single home looks nothing up. Such
    /// a response is dropped before it counts under its Call-ID: its request
    /// left from that transaction's home, the address its top Via names (RFC
    /// 3261 §18.1.1), so one arriving elsewhere does not match the sent-by it
    /// would carry (§18.1.2). One from a home of the same realm is taken: a front proxy
    /// reached the peer on the connection it has there. The front proxy's word that a request reached nobody
    /// is taken on any home: the proxy asked may hold another address.
    pub(super) fn response_off_home(
        &self,
        homes: &Homes,
        message: &SipMessage,
        home: HomeId,
    ) -> bool {
        let SipMessage::Response(resp) = message else { return false };
        if homes.count() < 2 || self.is_told_unreached {
            return false;
        }
        let branch = resp.top_via().branch().unwrap_or_default();
        let off = self.clients.get(branch).is_some_and(|t| !homes.are_of_one_realm(t.home, home));
        if off {
            self.metrics.responses_off_home.fetch_add(1, Relaxed);
        }
        off
    }
}
