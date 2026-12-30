//! The non-INVITE seeds: a client transaction re-sending its request, a
//! server transaction absorbing copies until its final, and a server
//! transaction Completed on the final the record holds (RFC 3261 §17.1.2,
//! §17.2.2).

use std::net::SocketAddr;

use sip_message::received::response_destination;
use sip_message::{Method, SipRequest, SipResponse};

use call::TxnKind;

use crate::timers::ms;

use super::super::key::{ServerTxnId, ServerTxnKey};
use super::super::lifetime::Hold;
use super::super::owner::Owner;
use super::super::reliable::Toward;
use super::super::txn::{NewTransaction, TxnId, TxnRef, TxnState};
use super::super::via_marks::{extract_via_custom_params, ViaMarks};
use super::Place;

impl Owner {
    /// A client non-INVITE keyed by `request`'s branch, attributed from its
    /// Via as `do_send_request` attributes what it sends (falling back to
    /// `call_ref`), `Trying`, sending `request`'s image once now, ahead of
    /// anything sent after the seed, then on its Timer E ladder from now — the
    /// next copy T1 after the seed — and giving up `bound_ms` from now, at most
    /// Timer F. `false` when the request names no branch or a client
    /// transaction holds it.
    pub(super) async fn seed_client_non_invite(
        &mut self,
        (call_ref, on): (&str, &Place<'_>),
        request: SipRequest,
        dest: SocketAddr,
        bound_ms: u64,
    ) -> bool {
        let Some(branch) = request.top_via().branch().filter(|b| !b.is_empty()).map(str::to_string)
        else {
            return false;
        };
        if self.clients.contains_key(&branch) {
            return false;
        }
        let ViaMarks { call_ref: via_call_ref, leg_id, incarnation_mark } =
            extract_via_custom_params(&request);
        let buf = request.image().clone();
        let (timer_f, timeout_kind) = self.client_timeout(TxnKind::NonInvite, &request);
        let max_ms = bound_ms.min(timer_f);
        let head = NewTransaction {
            id: TxnId::Client(branch.clone()),
            kind: TxnKind::NonInvite,
            method: request.method().clone(),
            cseq: request.cseq().seq(),
            call_id: request.call_id().as_str().to_string(),
            from_tag: request.from().tag().unwrap_or_default().to_string(),
            original_request: None,
            call_ref: via_call_ref.or_else(|| Some(call_ref.to_string())),
            leg_id,
            incarnation_mark,
            state: TxnState::Trying,
            destination: Some(dest),
            home: on.home,
        };
        self.open_txn_with(head, |txn| {
            txn.peer = on.peer.clone();
            txn.zone.clone_from(&on.zone);
        });
        self.start_client_retransmit(&branch, buf.clone(), dest, max_ms, timeout_kind);
        let homed = (on.homes, on.home);
        self.send_buffer(homed, request.call_id().as_str(), &buf, on.hop(dest)).await;
        true
    }

    /// A server non-INVITE holding no response, keyed by `request`'s top Via
    /// and method, `Trying`: a retransmission is absorbed with nothing sent
    /// until the consumer's final leaves on it (RFC 3261 §17.2.2), to the top
    /// Via's response target (§18.2.2). `false`
    /// when the request names no branch or its identity is occupied — the
    /// occupant is the copy that triggered the materialisation.
    pub(super) fn seed_server_non_invite(
        &mut self,
        (call_ref, on): (&str, &Place<'_>),
        request: SipRequest,
        leg_id: Option<String>,
    ) -> bool {
        let Some(key) = ServerTxnKey::of(&request) else { return false };
        if self.server(key.id()).is_some() {
            return false;
        }
        let head = NewTransaction {
            id: TxnId::Server(key.clone()),
            kind: TxnKind::NonInvite,
            method: request.method().clone(),
            cseq: request.cseq().seq(),
            call_id: request.call_id().as_str().to_string(),
            from_tag: request.from().tag().unwrap_or_default().to_string(),
            original_request: None,
            call_ref: Some(call_ref.to_string()),
            leg_id,
            incarnation_mark: None,
            state: TxnState::Trying,
            destination: response_destination(request.top_via()),
            home: on.home,
        };
        self.open_txn_with(head, |txn| on.is_with(txn, request.top_via()));
        true
    }

    /// A server non-INVITE Completed on the final `response` (RFC 3261
    /// §17.2.2), keyed by its top Via and method, held for `bound_ms` from
    /// now — what is left of its Timer J — `response` sent once now toward the
    /// transaction's destination, the top Via's response target, `dest` where
    /// it names none, and to each copy of its request: the record may be ahead
    /// of the wire, so the first copy may never have left, and a repeat is
    /// absorbed by the client transaction (§17.1.2.2). An occupant that has
    /// sent no final, opened by the copy that triggered the materialisation,
    /// takes `response` and keeps its own destination. `false` for a final to
    /// an INVITE, an ACK or a CANCEL, which no non-INVITE server transaction
    /// holds, when the response names no branch, or when its identity holds a
    /// transaction that has sent its final.
    pub(super) async fn seed_answered_non_invite(
        &mut self,
        (call_ref, on): (&str, &Place<'_>),
        (response, dest, bound_ms, leg_id): (SipResponse, SocketAddr, u64, Option<String>),
    ) -> bool {
        if matches!(response.cseq().method(), Method::Invite | Method::Ack | Method::Cancel) {
            return false;
        }
        let Some(key) = ServerTxnId::of_response(&response).map(ServerTxnId::to_key) else {
            return false;
        };
        let to = match self.server(key.id()) {
            Some(occupant) if !occupant.state.is_active() || !on.is_of(occupant) => return false,
            Some(occupant) => {
                let to = occupant.toward().unwrap_or(Toward::answer(dest));
                self.attribute_server(key.id(), call_ref);
                to
            }
            None => {
                let destination = response_destination(response.top_via()).unwrap_or(dest);
                let head = NewTransaction {
                    id: TxnId::Server(key.clone()),
                    kind: TxnKind::NonInvite,
                    method: response.cseq().method().clone(),
                    cseq: response.cseq().seq(),
                    call_id: response.call_id().as_str().to_string(),
                    from_tag: response.from().tag().unwrap_or_default().to_string(),
                    original_request: None,
                    call_ref: Some(call_ref.to_string()),
                    leg_id,
                    incarnation_mark: None,
                    state: TxnState::Completed,
                    destination: Some(destination),
                    home: on.home,
                };
                self.open_txn_with(head, |txn| on.is_with(txn, response.top_via()));
                self.hold_seeded_identity(TxnRef::Server(key.id()));
                on.toward(response.top_via(), destination)
            }
        };
        if let Some(txn) = self.server_mut(key.id()) {
            txn.state = TxnState::Completed;
            txn.last_response = Some(response.image().clone());
            txn.last_response_status = Some(response.status());
            txn.original_request = None;
        }
        self.hold_for(TxnRef::Server(key.id()), Hold::TimerJ, ms(bound_ms));
        let homed = (on.homes, on.home);
        self.send_buffer(homed, response.call_id().as_str(), response.image(), to).await;
        true
    }
}
