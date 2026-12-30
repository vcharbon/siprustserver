//! Seeding (ADR-0014 materialisation, ADR-0055 §2): rebuilding transactions
//! this layer never saw the first copy of, and re-offering the datagram that
//! arrived before they existed. The FSMs the seeds then run are `layer::client`
//! and `layer::server`; nothing protocol-shaped lives here.

use std::net::SocketAddr;

use sip_message::received::response_destination;
use sip_message::{serialize, Method, SipMessage, SipRequest, SipResponse};

use crate::seed::{HomedSeed, Reoffer, TxnSeed};
use crate::timers::{ms, TIMER_B};
use call::{TxnKind, TxnTimeoutKind};
use sip_retransmit::{Class, Ladder, Schedule};

use super::budget_gate::Direction;
use super::call_id_budget::Whom;
use super::client_give_up::left_past_a_repeat;
use super::home::{Arrival, HomeId, Homes};
use super::key::{ServerTxnId, ServerTxnKey};
use super::lifetime::Hold;
use super::owner::Owner;
use super::reliable::Toward;
use super::txn::{CancelWire, HeldCancel, NewTransaction, Timer, TxnId, TxnRef, TxnState};
use super::via_marks::{extract_via_custom_params, ViaMarks};

mod non_invite;
mod place;

use place::Place;

impl Owner {
    /// Put every seed in the map of its role, with the CANCEL a client INVITE
    /// seed carries, and return how many went in. A seed whose
    /// identity already holds a transaction of its role is skipped and counted,
    /// never displaced: the occupant is either the datagram that triggered the
    /// materialisation or a transaction this node built itself, and both
    /// outrank a rebuild. The one exception is an occupant with no final on
    /// an Accepted seed's identity: it takes the seed's 2xx, and that counts
    /// as seeded. Every seed is attributed to `call_ref` — a server seed
    /// included, where the admit path attributes an initial INVITE to no call,
    /// and an occupant attributed to none that takes a seed's final — so the
    /// self-release count (ADR-0014) holds the copy until the seed clears.
    /// A client seed gives up where its first copy would have, as far as the
    /// seed states what is left, or once an INVITE's callee had the time to
    /// repeat his 2xx ([`left_past_a_repeat`]); a server INVITE's backstop is an active
    /// INVITE's from now, so it lives at most one bound longer than it would
    /// have on the node that admitted it; an Accepted seed is held for Timer L
    /// from now.
    /// Each seed opens on its home, sends from it and is with its peer: an
    /// occupant of another home or peer takes nothing of it, and the seed is
    /// skipped, as one on a home not served is.
    pub(super) async fn do_seed(
        &mut self,
        homes: &Homes,
        call_ref: &str,
        seeds: Vec<HomedSeed>,
    ) -> usize {
        use std::sync::atomic::Ordering::Relaxed;
        let mut seeded = 0usize;
        for HomedSeed { txn, home, peer, zone, bye } in seeds {
            if homes.get(home).is_none() {
                self.metrics.txn_seed_skipped.fetch_add(1, Relaxed);
                continue;
            }
            let on = &Place { homes, home, peer, zone, bye };
            let went_in = match txn {
                TxnSeed::ClientInvite {
                    invite,
                    dest,
                    provisional,
                    cancel,
                    ack_ahead,
                    bound_ms,
                    invite_left_ms,
                } => {
                    let call_id = invite.call_id().as_str().to_string();
                    let cancelled = cancel.as_ref().filter(|_| provisional);
                    let cancelled =
                        cancelled.and_then(|cancel| cancel.top_via().branch().map(str::to_string));
                    let went_in = self.seed_client_invite(
                        (call_ref, on),
                        (invite, dest),
                        (bound_ms, invite_left_ms),
                        provisional,
                        cancel,
                    );
                    if let Some(branch) = cancelled.filter(|_| went_in) {
                        self.flush_cancel_on_provisional(homes, &branch).await;
                    }
                    if let Some((ack, to)) = ack_ahead.filter(|_| went_in && !provisional) {
                        self.send_buffer((homes, home), &call_id, &ack, on.hop(to)).await;
                    }
                    went_in
                }
                TxnSeed::ClientGivenUp { invite, dest, cancel, bound_ms, takes_2xx } => {
                    let sent = (invite, dest);
                    self.seed_client_given_up((call_ref, on), sent, cancel, bound_ms, takes_2xx)
                }
                TxnSeed::ClientRejected { invite, dest, bound_ms } => {
                    self.seed_client_rejected((call_ref, on), invite, dest, bound_ms)
                }
                TxnSeed::ServerInvite { request, to_tag, provisional, leg_id } => {
                    self.seed_server_invite((call_ref, on), request, to_tag, provisional, leg_id)
                        .await
                }
                TxnSeed::ServerAccepted { response, leg_id } => {
                    self.seed_accepted((call_ref, on), response, leg_id).await
                }
                TxnSeed::ServerRejected { response, dest, leg_id, bound_ms, awaits_ack } => {
                    let seed = (response, dest, leg_id, bound_ms, awaits_ack);
                    self.seed_rejected((call_ref, on), seed).await
                }
                TxnSeed::ClientNonInvite { request, dest, bound_ms } => {
                    self.seed_client_non_invite((call_ref, on), request, dest, bound_ms).await
                }
                TxnSeed::ServerNonInvite { request, leg_id } => {
                    self.seed_server_non_invite((call_ref, on), request, leg_id)
                }
                TxnSeed::ServerNonInviteAnswered { response, dest, bound_ms, leg_id } => {
                    let seed = (response, dest, bound_ms, leg_id);
                    self.seed_answered_non_invite((call_ref, on), seed).await
                }
            };
            if went_in {
                seeded += 1;
            } else {
                self.metrics.txn_seed_skipped.fetch_add(1, Relaxed);
            }
        }
        self.metrics.txn_seeded.fetch_add(seeded as u64, Relaxed);
        seeded
    }

    /// A server INVITE holding `request`, keyed by its top Via, `Proceeding`.
    /// Its responses go to the top Via's response target (RFC 3261 §18.2.2).
    /// `provisional` is cached and sent there once now, so a retransmission
    /// draws it again (§17.2.1); with none cached a retransmission, or the
    /// consumer's release (`release_trying`), draws a 100 Trying. `false` when
    /// the request names no branch or
    /// its identity is occupied.
    async fn seed_server_invite(
        &mut self,
        (call_ref, on): (&str, &Place<'_>),
        request: SipRequest,
        to_tag: Option<String>,
        provisional: Option<Box<SipResponse>>,
        leg_id: Option<String>,
    ) -> bool {
        let Some(key) = ServerTxnKey::of(&request) else { return false };
        if self.server(key.id()).is_some() {
            return false;
        }
        let destination = response_destination(request.top_via());
        let back = on.back(request.top_via());
        let head = NewTransaction {
            id: TxnId::Server(key.clone()),
            kind: TxnKind::Invite,
            method: Method::Invite,
            cseq: request.cseq().seq(),
            call_id: request.call_id().as_str().to_string(),
            from_tag: request.from().tag().unwrap_or_default().to_string(),
            original_request: Some(request),
            call_ref: Some(call_ref.to_string()),
            leg_id,
            incarnation_mark: None,
            state: TxnState::Proceeding,
            destination,
            home: on.home,
        };
        self.open_txn_with(head, |txn| {
            txn.back = back;
            txn.zone.clone_from(&on.zone);
            txn.uas_to_tag = to_tag.filter(|t| !t.is_empty());
            txn.seeded = true;
        });
        self.hold_seeded_identity(TxnRef::Server(key.id()));
        let Some(provisional) = provisional else { return true };
        if let Some(txn) = self.server_mut(key.id()) {
            txn.last_response = Some(provisional.image().clone());
            txn.last_response_status = Some(provisional.status());
        }
        if let Some(dest) = destination.map(|to| on.toward(provisional.top_via(), to)) {
            let homed = (on.homes, on.home);
            self.send_buffer(homed, provisional.call_id().as_str(), provisional.image(), dest)
                .await;
        }
        true
    }

    /// A server INVITE Accepted on `response` (RFC 6026 §7.1), keyed by its top
    /// Via. An occupant that has sent no final takes `response`; one a received
    /// copy of the INVITE opened sends it to the address that copy came from,
    /// having answered it with a provisional only. A seeded occupant and a
    /// fresh seed send nothing now: the 2xx's own retransmission ladder
    /// repeats it (RFC 3261 §13.3.1.4), and the first copy of the INVITE
    /// draws it. `false` when the response names no branch or its identity
    /// holds a transaction that has sent its final.
    async fn seed_accepted(
        &mut self,
        (call_ref, on): (&str, &Place<'_>),
        response: SipResponse,
        leg_id: Option<String>,
    ) -> bool {
        let Some(key) = ServerTxnId::of_response(&response).map(ServerTxnId::to_key) else {
            return false;
        };
        if let Some(occupant) = self.server(key.id()) {
            if !occupant.state.is_active() || !on.is_of(occupant) {
                return false;
            }
            let dest = occupant.toward().filter(|_| !occupant.seeded);
            let homed = (on.homes, on.home);
            self.attribute_server(key.id(), call_ref);
            self.accept(key.id(), &response);
            match dest {
                Some(dest) => {
                    let call_id = response.call_id().as_str();
                    self.send_buffer(homed, call_id, response.image(), dest).await;
                }
                None => self.owe_seeded_2xx(key.id()),
            }
            return true;
        }
        let head = NewTransaction {
            id: TxnId::Server(key.clone()),
            kind: TxnKind::Invite,
            method: Method::Invite,
            cseq: response.cseq().seq(),
            call_id: response.call_id().as_str().to_string(),
            from_tag: response.from().tag().unwrap_or_default().to_string(),
            original_request: None,
            call_ref: Some(call_ref.to_string()),
            leg_id,
            incarnation_mark: None,
            state: TxnState::Accepted,
            destination: response_destination(response.top_via()),
            home: on.home,
        };
        self.open_txn_with(head, |txn| on.is_with(txn, response.top_via()));
        self.hold_seeded_identity(TxnRef::Server(key.id()));
        self.accept(key.id(), &response);
        self.owe_seeded_2xx(key.id());
        true
    }

    /// The Accepted seed `id` names has not sent its 2xx from this node: the
    /// first copy of its INVITE draws it (`replay_cached`).
    fn owe_seeded_2xx(&mut self, id: ServerTxnId<'_>) {
        if let Some(txn) = self.server_mut(id) {
            txn.unsent_2xx = true;
        }
    }

    /// A server INVITE Completed on the non-2xx `response` (RFC 3261 §17.2.1),
    /// keyed by its top Via, the final sent toward that Via's response target
    /// (RFC 3261 §18.2.2; `dest` where it names none) on Timer G from now
    /// until the ACK, handed up when the seed awaits it, or Timer H. Over
    /// connections, where nothing is sent twice and no copy of the INVITE draws
    /// it, it leaves now: the record may be ahead of the wire. An
    /// occupant that has sent no final takes `response` as its final and sends
    /// it to its own destination, now and on Timer G.
    /// `false` when the response names no branch or its identity holds a
    /// transaction that has sent its final.
    async fn seed_rejected(
        &mut self,
        (call_ref, on): (&str, &Place<'_>),
        (response, dest, leg_id, bound_ms, awaits_ack): (
            SipResponse,
            SocketAddr,
            Option<String>,
            Option<u64>,
            bool,
        ),
    ) -> bool {
        let Some(key) = ServerTxnId::of_response(&response).map(ServerTxnId::to_key) else {
            return false;
        };
        let leaves_now = match self.server(key.id()) {
            Some(occupant) if !occupant.state.is_active() || !on.is_of(occupant) => return false,
            Some(occupant) => {
                let source = occupant.toward().unwrap_or(Toward::answer(dest));
                self.attribute_server(key.id(), call_ref);
                if let Some(txn) = self.server_mut(key.id()) {
                    txn.destination = Some(source.address());
                }
                Some(source)
            }
            None => {
                let dest = response_destination(response.top_via()).unwrap_or(dest);
                let head = NewTransaction {
                    id: TxnId::Server(key.clone()),
                    kind: TxnKind::Invite,
                    method: Method::Invite,
                    cseq: response.cseq().seq(),
                    call_id: response.call_id().as_str().to_string(),
                    from_tag: response.from().tag().unwrap_or_default().to_string(),
                    original_request: None,
                    call_ref: Some(call_ref.to_string()),
                    leg_id,
                    incarnation_mark: None,
                    state: TxnState::Completed,
                    destination: Some(dest),
                    home: on.home,
                };
                self.open_txn_with(head, |txn| on.is_with(txn, response.top_via()));
                self.hold_seeded_identity(TxnRef::Server(key.id()));
                self.is_reliable(on.home).then(|| on.toward(response.top_via(), dest))
            }
        };
        self.record_uas_tag(key.id(), &response);
        if let Some(txn) = self.server_mut(key.id()) {
            txn.state = TxnState::Completed;
            txn.last_response = Some(response.image().clone());
            txn.last_response_status = Some(response.status());
            txn.original_request = None;
        }
        if awaits_ack {
            self.await_refusal_ack(&response);
        }
        self.arm_final_hold(key.id(), TxnKind::Invite, response.status());
        if let Some(left) = bound_ms {
            self.hold_for(TxnRef::Server(key.id()), Hold::TimerH, ms(left));
        }
        if let Some(source) = leaves_now {
            let call_id = response.call_id().as_str();
            self.send_buffer((on.homes, on.home), call_id, response.image(), source).await;
        }
        true
    }

    /// The server INVITE transaction `id` names, Accepted on the 2xx
    /// `response` (RFC 6026 §7.1): the 2xx cached for its INVITE's copies,
    /// its To-tag bound, held for Timer L from now.
    fn accept(&mut self, id: ServerTxnId<'_>, response: &SipResponse) {
        self.record_uas_tag(id, response);
        if let Some(txn) = self.server_mut(id) {
            txn.state = TxnState::Accepted;
            txn.last_response = Some(response.image().clone());
            txn.last_response_status = Some(response.status());
            txn.original_request = None;
        }
        self.hold(TxnRef::Server(id), Hold::TimerL);
    }

    /// Hold the identity of the server seed `id` names in the node's shared
    /// refusals while it lives, as the admit path does for an INVITE it
    /// admits, so no stage ahead of this layer refuses a copy of it.
    fn hold_seeded_identity(&mut self, id: TxnRef<'_>) {
        let Some(refusals) = self.refusals.clone() else { return };
        let Some(txn) = self.txn_mut(id) else { return };
        let held = refusals.hold((txn.branch(), &txn.call_id, &txn.from_tag), txn.with_peer());
        txn.held = Some(held);
    }

    /// A client INVITE keyed by `invite`'s branch, attributed from its Via as
    /// `do_send_request` attributes the INVITEs it sends (falling back to
    /// `call_ref` when the Via names no `cr`), with its bound armed. It opens
    /// `Proceeding` when the record holds a provisional for it, else `Trying`,
    /// so a CANCEL on it waits for one (RFC 3261 §9.1). A `Trying` seed
    /// re-sends its INVITE at the seed, as a client in `Trying`
    /// retransmits (§17.1.1.2): the callee's server transaction answers that
    /// copy with its latest provisional (§17.2.1), so the copy learns a
    /// provisional the record lost, PRACKs a reliable one, and releases a
    /// CANCEL held on it. It gives up at `bound_ms`, what is left of the
    /// first copy's Timer B, where the seed states it; else, once a provisional is
    /// known, at what is left of its INVITE bound, `invite_left_ms`. A
    /// `Trying` seed that states no `bound_ms` runs Timer A, whose first rung is
    /// that copy, and what is left of Timer B and of the first-response
    /// deadline (ADR-0044), a hop silent past them being a dead one. The three
    /// leave a callee that answered the time to repeat his 2xx, ended or not
    /// ([`left_past_a_repeat`]).
    /// `cancel` is held on it ([`seed_held_cancel`](Self::seed_held_cancel)), and leaves at the seed
    /// of one in `Proceeding`. `false` when the INVITE
    /// names no branch or a client transaction holds it.
    fn seed_client_invite(
        &mut self,
        (call_ref, on): (&str, &Place<'_>),
        (invite, dest): (SipRequest, SocketAddr),
        (bound_ms, invite_left_ms): (Option<u64>, Option<u64>),
        provisional: bool,
        cancel: Option<Box<SipRequest>>,
    ) -> bool {
        let Some(branch) = self.vacant_client_branch(&invite) else { return false };
        let full = self.invite_initial_timeout_ms;
        let age = invite_left_ms.map_or(0, |left| full.saturating_sub(left));
        let invite_left = left_past_a_repeat(full, age);
        let unheard = !provisional && bound_ms.is_none();
        let (left, kind) = if unheard {
            let (timer_b, kind) = self.client_timeout(TxnKind::Invite, &invite);
            (left_past_a_repeat(timer_b, age), kind)
        } else {
            (bound_ms.map_or(invite_left, |left| left.min(full)), TxnTimeoutKind::Transaction)
        };
        let ladder = unheard.then(|| self.invite_ladder(on.home, left)).flatten();
        if unheard {
            self.arm_first_response(&branch, &invite, left, age);
        }
        let bound = self.arm(Timer::ClientTimeout(branch.clone()), ms(left));
        let resend = (!provisional)
            .then(|| bytes::Bytes::from(serialize(&SipMessage::Request(invite.clone()))));
        let state = if provisional { TxnState::Proceeding } else { TxnState::Trying };
        let head = client_invite_head((call_ref, on), &branch, invite, dest, state);
        self.open_txn_with(head, |txn| {
            txn.peer = on.peer.clone();
            txn.zone.clone_from(&on.zone);
            txn.timeout_kind = kind;
            txn.timeout_key = Some(bound);
            txn.ladder = ladder;
            txn.seed_resend = resend;
            txn.dead_hop_reported = bound_ms.is_some();
            txn.invite_left = Some(invite_left);
            txn.take_seeded_bye(&on.bye);
        });
        if let Some(cancel) = cancel {
            self.seed_held_cancel(&branch, *cancel, dest);
        }
        self.release_seed_resend(&branch);
        true
    }

    /// A client INVITE keyed by `invite`'s branch, attributed from its Via as
    /// [`seed_client_invite`](Self::seed_client_invite) attributes it,
    /// Completed on a non-2xx final and held for `bound_ms` from now, so each
    /// copy of the final is ACKed and absorbed (RFC 3261 §17.1.1.2). `false`
    /// when the INVITE names no branch or a client transaction holds it.
    fn seed_client_rejected(
        &mut self,
        (call_ref, on): (&str, &Place<'_>),
        invite: SipRequest,
        dest: SocketAddr,
        bound_ms: u64,
    ) -> bool {
        let Some(branch) = self.vacant_client_branch(&invite) else { return false };
        let head = client_invite_head((call_ref, on), &branch, invite, dest, TxnState::Completed);
        self.open_txn_with(head, |txn| {
            txn.peer = on.peer.clone();
            txn.zone.clone_from(&on.zone);
            txn.take_seeded_bye(&on.bye);
        });
        self.hold_for(TxnRef::Client(&branch), Hold::TimerD, ms(bound_ms));
        true
    }

    /// A client INVITE nothing answered by its Timer B, keyed and
    /// attributed as [`seed_client_invite`](Self::seed_client_invite) does,
    /// held for `bound_ms` from now as a give-up holds it, `cancel`
    /// awaiting a late provisional (RFC 3261 §9.1). Where it `takes_2xx`, a late
    /// one is handed up, as after a give-up in Proceeding
    /// ([`Transaction::owes_2xx_nothing`](super::txn::Transaction::owes_2xx_nothing)).
    /// `false` when the INVITE names no branch or a client transaction holds it.
    fn seed_client_given_up(
        &mut self,
        (call_ref, on): (&str, &Place<'_>),
        (invite, dest): (SipRequest, SocketAddr),
        cancel: Option<Box<SipRequest>>,
        bound_ms: u64,
        takes_2xx: bool,
    ) -> bool {
        let Some(branch) = self.vacant_client_branch(&invite) else { return false };
        let head = client_invite_head((call_ref, on), &branch, invite, dest, TxnState::Trying);
        self.open_txn_with(head, |txn| {
            txn.peer = on.peer.clone();
            txn.zone.clone_from(&on.zone);
            txn.take_seeded_bye(&on.bye);
            if takes_2xx {
                txn.timeout_kind = TxnTimeoutKind::Transaction;
            }
        });
        self.hold_for(TxnRef::Client(&branch), Hold::GaveUp, ms(bound_ms));
        if let Some(cancel) = cancel {
            self.seed_held_cancel(&branch, *cancel, dest);
        }
        true
    }

    /// Timer A of an INVITE seeded on `home`, bounded at `max_ms`; `None` where that
    /// home's transport retransmits nothing.
    fn invite_ladder(&self, home: HomeId, max_ms: u64) -> Option<Ladder> {
        let schedule = Schedule::rfc(Class::InviteClient).with_give_up(ms(max_ms.min(TIMER_B)));
        self.ladder_on(home, schedule).map(|(ladder, _)| ladder)
    }

    /// The branch of `invite`, `None` where it names none or a client
    /// transaction holds it.
    fn vacant_client_branch(&self, invite: &SipRequest) -> Option<String> {
        let branch = invite.top_via().branch().filter(|b| !b.is_empty())?;
        (!self.clients.contains_key(branch)).then(|| branch.to_string())
    }

    /// Re-send the INVITE of the seeded `Trying` transaction at `branch`: the
    /// callee's server transaction answers it with its latest provisional (RFC
    /// 3261 §17.2.1). Its ladder, if it has one, goes on from there. A
    /// transaction past its bound, or whose INVITE was already re-sent,
    /// re-sends nothing.
    pub(super) fn release_seed_resend(&mut self, branch: &str) {
        let Some(buf) = self
            .clients
            .get_mut(branch)
            .filter(|t| !t.lifetime.gave_up())
            .and_then(|t| t.seed_resend.take())
        else {
            return;
        };
        let key = self.arm(Timer::ClientRetransmit(branch.to_string()), ms(0));
        if let Some(txn) = self.clients.get_mut(branch) {
            txn.retransmit_buf = Some(buf);
            txn.retransmit_key = Some(key);
        }
    }

    /// Hold the CANCEL the record says was sent for the seeded client INVITE
    /// at `branch` and still awaits its first provisional (RFC 3261 §9.1).
    fn seed_held_cancel(&mut self, branch: &str, cancel: SipRequest, dest: SocketAddr) {
        let buf = bytes::Bytes::from(serialize(&SipMessage::Request(cancel)));
        let Some(txn) = self.clients.get_mut(branch) else { return };
        txn.held_cancel = Some(HeldCancel::new(buf, dest, CancelWire::Held));
        self.metrics.cancels_held.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.release_seed_resend(branch);
    }

    /// Process `message` as an inbound datagram against the transactions now
    /// in the map, building none and emitting nothing for a miss: a response
    /// matching a client transaction and a CANCEL matching an active INVITE
    /// server transaction run their first-arrival path (a non-2xx INVITE final
    /// is ACKed and held for Timer D, a CANCEL draws 200 + 487 and `Cancelled`)
    /// and re-emit with `matched_client_txn = true`; a request a server
    /// transaction matches (§17.2.3) is absorbed with nothing sent: the layer
    /// answered that datagram when it emitted it, and §17.2.1 replays a
    /// response only to a retransmission received from the wire. Under a
    /// muted Call-ID it is dropped, counted once already on its arrival. It is
    /// taken as arrived where `arrival` says, the home its consumer names.
    pub(super) async fn do_reoffer(
        &mut self,
        homes: &Homes,
        message: SipMessage,
        arrival: Arrival,
    ) -> Reoffer {
        if !self.not_muted((message.call_id().as_str(), Whom::Unknown, arrival.1), Direction::In) {
            return Reoffer::Muted;
        }
        if self.is_answer_of_another_peer(&message) {
            return Reoffer::Unmatched;
        }
        let matched = match message {
            SipMessage::Response(resp) => self.inbound_response(homes, resp, arrival, true).await,
            SipMessage::Request(req) if req.method() == Method::Cancel => {
                self.handle_cancel(homes, req, arrival, None).await
            }
            SipMessage::Request(req) => {
                ServerTxnId::of_request(&req).is_some_and(|id| self.server(id).is_some())
            }
        };
        if matched {
            Reoffer::Matched
        } else {
            Reoffer::Unmatched
        }
    }
}

/// The client transaction of the seeded `invite` on `branch`, attributed from
/// its Via, to `call_ref` where that names no call.
fn client_invite_head(
    (call_ref, on): (&str, &Place<'_>),
    branch: &str,
    invite: SipRequest,
    dest: SocketAddr,
    state: TxnState,
) -> NewTransaction {
    let ViaMarks { call_ref: via_call_ref, leg_id, incarnation_mark } =
        extract_via_custom_params(&invite);
    NewTransaction {
        id: TxnId::Client(branch.to_string()),
        kind: TxnKind::Invite,
        method: Method::Invite,
        cseq: invite.cseq().seq(),
        call_id: invite.call_id().as_str().to_string(),
        from_tag: invite.from().tag().unwrap_or_default().to_string(),
        original_request: Some(invite),
        call_ref: via_call_ref.or_else(|| Some(call_ref.to_string())),
        leg_id,
        incarnation_mark,
        state,
        destination: Some(dest),
        home: on.home,
    }
}
