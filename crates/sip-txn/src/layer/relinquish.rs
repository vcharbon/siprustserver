//! Relinquishing a call's transactions: every transaction attributed to a call
//! is deleted with nothing sent, because another node serves the call now —
//! the inverse of seeding (`seed`). A message for one of them reaching this
//! layer afterwards is a new arrival, handed to the consumer to route afresh.

use tokio::sync::oneshot;

use super::home::Homes;
use super::key::ServerTxnKey;
use super::owner::Owner;
use super::txn::{TxnRef, TxnState};

impl Owner {
    /// Delete every client and server transaction attributed to `call_ref`,
    /// settled client ones included, their timers with them, owing nothing:
    /// no CANCEL, no final, no retransmission. The things sent are those held
    /// for a message already taken: the ACK a client INVITE holds for its
    /// non-2xx (`layer::held_ack`), and the 200 a server INVITE holds for the
    /// CANCEL that cancelled it (`layer::held_cancel`); its 487 is the node
    /// serving the call's to send. The
    /// call's self-release watch goes too, so no `CallQuiesced` follows.
    /// Replies with how many went.
    pub(super) async fn relinquish_call(
        &mut self,
        homes: &Homes,
        call_ref: &str,
        reply: oneshot::Sender<usize>,
    ) {
        self.self_release_watch.disarm(call_ref);
        let txns = self.txn_index.get(call_ref);
        let clients: Vec<String> =
            txns.into_iter().flat_map(|t| t.every_client().map(str::to_string)).collect();
        let servers: Vec<ServerTxnKey> =
            txns.into_iter().flat_map(|t| t.server.iter().cloned()).collect();
        for branch in &clients {
            self.send_held_ack(homes, branch).await;
        }
        for key in &servers {
            self.waive_held_final(key);
        }
        let clients = clients.iter().filter(|b| self.delete_txn(TxnRef::Client(b))).count();
        let servers = servers.iter().filter(|k| self.delete_txn(TxnRef::Server(k.id()))).count();
        let _ = reply.send(clients + servers);
    }

    /// Delete the Accepted client transactions of `call_ref`, sending
    /// nothing: a release that does not end the call leaves their dialogs to
    /// the node that still serves it, so none may draw the layer's ACK or BYE.
    /// A Completed non-INVITE draws neither and stays, absorbing what repeats
    /// its final. Returns how many went.
    pub(super) fn relinquish_accepted_of_call(&mut self, call_ref: &str) -> usize {
        let accepted: Vec<String> = self
            .txn_index
            .get(call_ref)
            .into_iter()
            .flat_map(|t| t.settled.iter())
            .filter(|b| self.clients.get(b).is_some_and(|t| t.state == TxnState::Accepted))
            .map(str::to_string)
            .collect();
        accepted.iter().filter(|b| self.delete_txn(TxnRef::Client(b))).count()
    }
}

impl Owner {
    /// Delete the one server transaction `key`, its timers with it, owing
    /// nothing but the 200 to a CANCEL it holds. Replies whether it was there.
    pub(super) fn relinquish_server(&mut self, key: &ServerTxnKey, reply: oneshot::Sender<bool>) {
        self.waive_held_final(key);
        let _ = reply.send(self.delete_txn(TxnRef::Server(key.id())));
    }

    /// Delete the one server transaction `key` while it has sent no final
    /// and holds no CANCEL's answers, owing nothing. Returns whether it went.
    pub(super) fn relinquish_unanswered_server(&mut self, key: &ServerTxnKey) -> bool {
        let unanswered = self.server(key.id()).is_some_and(|t| {
            matches!(t.state, TxnState::Trying | TxnState::Proceeding) && t.unsent_cancel.is_none()
        });
        unanswered && self.delete_txn(TxnRef::Server(key.id()))
    }
}

impl Owner {
    /// Delete the one client transaction on `branch`, its timers with it,
    /// owing nothing but the ACK it holds for a non-2xx final it took.
    /// Replies whether it was there.
    pub(super) async fn relinquish_client(
        &mut self,
        homes: &Homes,
        branch: &str,
        reply: oneshot::Sender<bool>,
    ) {
        self.send_held_ack(homes, branch).await;
        let _ = reply.send(self.delete_txn(TxnRef::Client(branch)));
    }
}
