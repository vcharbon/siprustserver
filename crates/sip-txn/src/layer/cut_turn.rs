//! What a turn that panicked leaves of the transaction it was for, settled. The
//! tables of the others hold: a transaction enters its map whole and leaves it by
//! steps none of which another's panic skips ([`Owner::delete_txn`]), and a timer that
//! fired left its transaction's `Key`s first.
//!
//! - A server transaction the turn opened and handed nobody up for is forsaken, and
//!   its request refused: a new INVITE by the node's refusal, its copies with it;
//!   what came on a connection by the refusal owed there. Over UDP any other
//!   request comes again.
//! - An INVITE whose CANCEL the consumer was told of takes its 487.
//! - A server transaction there before stays. Its final set and no hold armed, it takes the hold.
//! - A client transaction that nothing would end, or whose final nobody was told, is
//!   deleted and told as a `Timeout`. One still waiting stays: it lost a message.
//! - A request that never opened its transaction is told so too.

use sip_message::{Bytes, Method, SipMessage, SipRequest};

use call::TxnKind;
use sip_net::parse_datagram;
use tokio::sync::oneshot;

use crate::event::{ClientTransactionHandle, TransactionEvent};

use super::handle::Command;
use super::home::{Arrival, Homes};
use super::key::ServerTxnId;
use super::lifetime::Lifetime;
use super::next_hop::NextHop;
use super::owner::Owner;
use super::refusals::Verdict;
use super::txn::{Timer, TxnRef};
use super::unrepeated::Dropped;
use super::via_marks::{extract_via_custom_params, ViaMarks};

/// What is kept of a turn's work, for what settles behind it.
pub(super) enum Took {
    /// A packet received there.
    Packet(Bytes, Arrival),
    Timer(Timer),
    /// A request the consumer sends.
    Send {
        image: Bytes,
        hop: NextHop,
        kind: TxnKind,
        reply: oneshot::Sender<ClientTransactionHandle>,
    },
    /// A message of the consumer, or handed back by it or by the transport.
    Message(Bytes),
    /// What is of this call, by its reference and by a Call-ID where one is told.
    Call(Option<String>, Option<String>),
}

impl Took {
    pub(super) fn of(command: &Command) -> Self {
        match command {
            Command::SendResponse { msg, .. } | Command::SendStatelessResponse { msg, .. } => {
                Took::Message(msg.image().clone())
            }
            Command::TakeBack2xx { resp, .. } => Took::Message(resp.image().clone()),
            Command::Reoffer { message, .. } => Took::Message(message.image().clone()),
            Command::SendRaw { call_id, .. } | Command::ReleaseCancel { call_id, .. } => {
                Took::Call(None, Some(call_id.clone()))
            }
            Command::Seed { call_ref, .. }
            | Command::CancelTxnsForCall { call_ref, .. }
            | Command::RelinquishCall { call_ref, .. }
            | Command::RelinquishAccepted { call_ref, .. }
            | Command::AttachServerToCall { call_ref, .. }
            | Command::ForgetUnansweredOfCall { call_ref, .. }
            | Command::AnswerUnansweredInvitesOfCall { call_ref, .. }
            | Command::ActiveTxnCount { call_ref, .. }
            | Command::WatchSelfRelease { call_ref, .. } => {
                Took::Call(Some(call_ref.clone()), None)
            }
            _ => Took::Call(None, None),
        }
    }
}

impl Owner {
    /// Which call `took` is of, for the log and the run of panics.
    pub(super) fn call_of(&self, took: &Took) -> Option<String> {
        match took {
            Took::Packet(raw, _) | Took::Message(raw) => self.call_id_in(raw),
            Took::Send { image, .. } => self.call_id_in(image),
            Took::Timer(timer) => timer.of().and_then(|id| Some(self.txn(id)?.call_id.clone())),
            Took::Call(call_ref, call_id) => call_ref.clone().or_else(|| call_id.clone()),
        }
    }

    /// Settle what the turn that took `took` left.
    pub(super) async fn clear(&mut self, homes: &Homes, took: Took) {
        match took {
            Took::Packet(raw, arrival) => match self.read(&raw) {
                Some(SipMessage::Request(req)) => self.refuse_cut(homes, req, arrival).await,
                Some(SipMessage::Response(resp)) => {
                    self.settle_client(resp.top_via().branch().unwrap_or_default())
                }
                None => {}
            },
            Took::Timer(timer) => {
                if let Some(TxnRef::Client(branch)) = timer.of() {
                    self.settle_client(branch);
                }
            }
            Took::Send { image, hop, kind, reply } => {
                let Some(SipMessage::Request(req)) = self.read(&image) else { return };
                self.settle_unsent(&req, &hop, kind);
                let _ = reply.send(handle_of(req, &hop, kind));
            }
            Took::Message(raw) => match self.read(&raw) {
                Some(SipMessage::Request(req)) => {
                    self.settle_client(req.top_via().branch().unwrap_or_default())
                }
                Some(SipMessage::Response(resp)) => {
                    self.settle_client(resp.top_via().branch().unwrap_or_default());
                    if let Some(id) = ServerTxnId::of_response(&resp) {
                        self.settle_answered(id);
                    }
                }
                None => {}
            },
            Took::Call(call_ref, _) => {
                let txns = call_ref.and_then(|call_ref| self.txn_index.get(&call_ref));
                let clients: Vec<String> =
                    txns.into_iter().flat_map(|t| t.every_client().map(str::to_string)).collect();
                clients.iter().for_each(|branch| self.settle_client(branch));
            }
        }
    }

    /// The message `raw`, again.
    pub(super) fn read(&self, raw: &Bytes) -> Option<SipMessage> {
        let parsed = parse_datagram(raw.clone(), |raw| self.parser.parse_shared(raw));
        parsed.ok().and_then(Result::ok)
    }

    async fn refuse_cut(&mut self, homes: &Homes, req: SipRequest, (src, home): Arrival) {
        if let (Some(refusals), Some(held)) = (&self.refusals, self.done.held.take()) {
            refusals.release(held);
        }
        let is_cancel = req.method() == Method::Cancel;
        if self.done.handed_up && !is_cancel || req.method() == Method::Ack {
            return;
        }
        let to = self.answered_at(&req, src, home);
        let req = self.received(req, src, home).request;
        if self.done.handed_up {
            return self.finish_cut_cancel((homes, home), &req, to).await;
        }
        if let Some(id) = ServerTxnId::of_request(&req) {
            if self.done.opened {
                self.forsake_server(id);
            }
            if self.server(id).is_some() {
                return;
            }
        }
        let is_new_call = req.method() == Method::Invite && req.to().tag().is_none();
        let Some(refusals) = self.refusals.clone().filter(|_| is_new_call) else {
            return self.owe_refusal(&req, (to, home), Dropped::NoRoom);
        };
        if let (Verdict::Refused { .. }, Ok(refusal)) =
            (refusals.refuse(&req, to.peer()), refusals.answer(&req))
        {
            let call_id = req.call_id().as_str();
            self.send_buffer((homes, home), call_id, refusal.image(), to).await;
        }
    }

    /// End the client transaction at `branch` where nothing else would, or where
    /// its final reached nobody.
    fn settle_client(&mut self, branch: &str) {
        let Some(txn) = self.clients.get(branch) else { return };
        let stands = match txn.state.is_active() {
            true => txn.timeout_key.is_some() || txn.lifetime.gave_up(),
            false => self.done.handed_up || !self.done.finished,
        };
        if stands {
            return;
        }
        let told = self.done.handed_up || txn.orphaned || txn.dead_hop_reported;
        let event = (!told).then(|| self.timeout_of(txn));
        if let Some(event) = event {
            self.emit_critical(event);
        }
        self.delete_txn(TxnRef::Client(branch));
    }

    /// The server transaction `id` sent its final and has no hold: it takes it.
    pub(super) fn settle_answered(&mut self, id: ServerTxnId<'_>) {
        let unheld = |lifetime| matches!(lifetime, Lifetime::Active { .. });
        let answered = self.server(id).filter(|txn| {
            !txn.state.is_active() && unheld(txn.lifetime) && txn.unsent_cancel.is_none()
        });
        if let Some((kind, status)) =
            answered.and_then(|txn| Some((txn.kind, txn.last_response_status?)))
        {
            self.arm_final_hold(id, kind, status);
        }
    }

    fn settle_unsent(&mut self, req: &SipRequest, hop: &NextHop, kind: TxnKind) {
        let branch = req.top_via().branch().unwrap_or_default();
        if self.clients.get(branch).is_some() {
            return self.settle_client(branch);
        }
        if matches!(req.method(), Method::Ack | Method::Cancel) {
            return;
        }
        let ViaMarks { call_ref, leg_id, incarnation_mark } = extract_via_custom_params(req);
        let (_, timeout_kind) = self.client_timeout(kind, req);
        self.emit_critical(TransactionEvent::Timeout {
            branch: branch.to_string(),
            call_ref,
            leg_id,
            incarnation_mark,
            method: Some(req.method().to_string()),
            cseq: req.cseq().seq(),
            destination: Some(hop.address),
            peer: hop.peer.as_ref().map(|peer| peer.name.clone()),
            kind: timeout_kind,
        });
    }
}

/// What the consumer holds of the request `req` it sent.
fn handle_of(req: SipRequest, hop: &NextHop, kind: TxnKind) -> ClientTransactionHandle {
    let branch = req.top_via().branch().unwrap_or_default().to_string();
    let destination = hop.address;
    match kind {
        TxnKind::Invite => {
            ClientTransactionHandle::Invite { branch, original_invite: req, destination }
        }
        TxnKind::NonInvite => {
            ClientTransactionHandle::NonInvite { branch, original_request: req, destination }
        }
    }
}

#[cfg(test)]
mod tests;
