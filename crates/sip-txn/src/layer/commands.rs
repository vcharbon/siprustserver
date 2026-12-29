//! The command funnel's dispatch: each [`Command`] a handle sent, run on the
//! owner and answered on its reply channel.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_net::stream::{Ends, PeerIdentity};
use sip_net::PeerAt;

use super::call_txns::CallTxns;
use super::handle::Command;
use super::home::{Homes, Served};
use super::owner::Owner;
use super::txn::TxnState;
use call::TxnKind;

impl Owner {
    pub(super) async fn handle_command(&mut self, homes: &Homes, cmd: Command) {
        match cmd {
            Command::SendRequest { msg, dest, home, txn_type, reply } => {
                let handle = self.do_send_request((homes, home), *msg, dest, txn_type).await;
                let _ = reply.send(handle);
            }
            Command::SendResponse { msg, dest, home, awaits_ack, reply } => {
                if awaits_ack {
                    self.await_refusal_ack(&msg);
                }
                let sent = if self.keeps_no_trace_of(&msg) {
                    self.do_send_stateless_response((homes, home), *msg, dest).await
                } else {
                    self.do_send_response((homes, home), *msg, dest).await
                };
                let _ = reply.send(sent);
            }
            Command::EventsEntered { reply } => {
                let all_in =
                    self.deferred_events.is_empty() && self.deferred_unattributed.is_empty();
                let _ = reply.send(all_in.then(|| self.event_ages.handled.mark()));
            }
            Command::SendStatelessResponse { msg, dest, home, reply } => {
                let sent = self.do_send_stateless_response((homes, home), *msg, dest).await;
                let _ = reply.send(sent);
            }
            Command::SendRaw { call_id, buf, dest, home, reply } => {
                let dest = self.repeated_at(&buf, dest, home);
                self.send_buffer((homes, home), &call_id, &buf, dest).await;
                let _ = reply.send(());
            }
            Command::Seed { call_ref, seeds, over, reply } => {
                if let Some(key) = over {
                    self.relinquish_unanswered_server(&key);
                }
                let _ = reply.send(self.do_seed(homes, &call_ref, seeds).await);
            }
            Command::Reoffer { message, src, home, whose: (peer, zone), reply } => {
                self.sender = peer.map(|peer| told_by(peer, (src, homes.get(home))));
                self.zone = zone;
                let disposition = self.do_reoffer(homes, *message, (src, home)).await;
                self.sender = None;
                self.zone = None;
                let _ = reply.send(disposition);
            }
            Command::TakeBack2xx { resp, reply } => {
                let _ = reply.send(self.take_back_2xx(homes, &resp).await);
            }
            Command::CancelTxnsForCall { call_ref, origins, reply } => {
                self.do_cancel_txns_for_call(&call_ref, origins);
                let _ = reply.send(());
            }
            Command::RelinquishCall { call_ref, reply } => {
                self.relinquish_call(homes, &call_ref, reply).await
            }
            Command::RelinquishServer { key, reply } => self.relinquish_server(&key, reply),
            Command::RelinquishUnansweredServer { key, reply } => {
                let _ = reply.send(self.relinquish_unanswered_server(&key));
            }
            Command::AttachServerToCall { key, call_ref } => {
                self.attach_server_to_call(&key, &call_ref)
            }
            Command::RelinquishClient { branch, reply } => {
                self.relinquish_client(homes, &branch, reply).await
            }
            Command::RelinquishAccepted { call_ref, reply } => {
                let _ = reply.send(self.relinquish_accepted_of_call(&call_ref));
            }
            Command::ForgetUnansweredOfCall { call_ref, reply } => {
                let _ = reply.send(self.forget_unanswered_of_call(&call_ref));
            }
            Command::AnswerUnansweredInvitesOfCall { call_ref, status, reason, reply } => {
                let answered =
                    self.answer_unanswered_invites_of_call(homes, &call_ref, status, &reason).await;
                let _ = reply.send(answered);
            }
            Command::ActiveTxnCount { call_ref, call_ids, reply } => {
                let on_books = self.txn_index.get(call_ref.as_str()).map_or(0, CallTxns::on_books);
                let _ = reply.send(on_books + self.unattributed_serving(&call_ids));
            }
            Command::Unanswered { reply } => {
                let waits = |kind: &TxnKind, state: TxnState| match kind {
                    TxnKind::Invite => state == TxnState::Trying,
                    _ => state.is_active(),
                };
                let clients = self.clients.values().filter(|t| waits(&t.kind, t.state));
                let servers = self.servers.values().filter(|t| waits(&t.kind, t.state));
                let _ = reply.send(clients.count() + servers.count());
            }
            Command::HoldsClient { branch, reply } => {
                let _ = reply.send(self.clients.contains_key(&branch));
            }
            Command::ReleaseCancel { call_id, from_tag, cseq, invite, whence, reply } => {
                let key = (call_id, from_tag, cseq, whence.0, whence.1);
                let _ = reply.send(self.release_held_cancel(homes, &key, invite).await);
            }
            Command::ReleaseAck { branch, reply } => {
                let _ = reply.send(self.send_held_ack(homes, &branch).await);
            }
            Command::ReleaseTrying { key, reply } => {
                let _ = reply.send(self.send_first_trying(homes, key.id()).await);
            }
            Command::ArmTrying { key } => self.arm_trying_now(key),
            Command::WatchSelfRelease { call_ref, call_ids, reply } => {
                self.watch_self_release(call_ref, call_ids);
                let _ = reply.send(());
            }
        }
    }
}

/// The sender of a message handed back from `src` on the home `served`, as `peer`
/// names it.
fn told_by(peer: PeerAt, (src, served): (SocketAddr, Option<&Served>)) -> Arc<PeerIdentity> {
    let local = served.map_or(src, |served| served.endpoint().local_addr());
    let ends = Ends { local, peer: peer.last_at.unwrap_or(src) };
    Arc::new(PeerIdentity::told(peer.name, ends))
}
