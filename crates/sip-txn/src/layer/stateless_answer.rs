//! A final sent as a stateless UAS sends it (RFC 3261 §8.2.7): the answer to
//! a request its consumer found no call for leaves raw, and the server
//! transaction the request opened leaves the layer with no trace, so such a
//! request holds state only while it waits for its consumer.

use std::net::SocketAddr;

use bytes::Bytes;
use sip_message::{Method, SipResponse};

use super::home::{HomeId, Homes};
use super::key::ServerTxnId;
use super::owner::Owner;
use super::reliable::Toward;
use super::txn::{Transaction, TxnState};

impl Owner {
    /// Send `msg` as a stateless UAS (RFC 3261 §8.2.7) and return the
    /// datagram that left: the server transaction its request opened is
    /// forsaken ([`forsake_server`](Self::forsake_server)) and `msg`, held to
    /// the To-tag this layer binds ([`bind_to_tag`](Self::bind_to_tag)),
    /// leaves once, raw, from that transaction's home to its destination
    /// (§18.2.2), else from `home` to `dest`. A provisional, and a transaction
    /// that already sent a response or holds a CANCEL's answers, go through
    /// [`do_send_response`](Self::do_send_response).
    pub(super) async fn do_send_stateless_response(
        &mut self,
        (homes, home): (&Homes, HomeId),
        msg: SipResponse,
        dest: SocketAddr,
    ) -> Bytes {
        let key = ServerTxnId::of_response(&msg).map(ServerTxnId::to_key);
        let holder = key.as_ref().and_then(|key| self.server(key.id()));
        let unsent = holder.is_none_or(has_sent_nothing);
        if msg.status() < 200 || !unsent {
            return self.do_send_response((homes, home), msg, dest).await;
        }
        let home = holder.map_or(home, |txn| txn.home);
        let dest = holder.and_then(Transaction::toward).unwrap_or(Toward::answer(dest));
        let options = self.keeps_no_trace_of(&msg);
        let msg = self.bind_to_tag(msg, home);
        if let Some(key) = &key {
            self.forsake_server(key.id());
        }
        let buf = msg.image().clone();
        if options {
            self.send_uncounted((homes, home), &buf, dest).await;
        } else {
            self.send_buffer((homes, home), msg.call_id().as_str(), &buf, dest).await;
        }
        buf
    }

    /// Whether `msg` is the final to an out-of-dialog OPTIONS held for its
    /// connection alone: under
    /// [`stateless_options`](crate::TransactionConfig) it is forgotten once
    /// answered, as one received by datagram never was held.
    pub(super) fn keeps_no_trace_of(&self, msg: &SipResponse) -> bool {
        let out_of_dialog = |txn: &Transaction| {
            let request = txn.original_request.as_ref();
            self.is_reliable(txn.home) && request.is_some_and(|r| r.to().tag().is_none())
        };
        self.stateless_options
            && msg.status() >= 200
            && *msg.cseq().method() == Method::Options
            && ServerTxnId::of_response(msg)
                .and_then(|id| self.server(id))
                .is_some_and(out_of_dialog)
    }
}

/// Whether the server transaction `txn` has sent nothing and owes nothing:
/// `Trying`, no response cached, no CANCEL's answers held.
fn has_sent_nothing(txn: &Transaction) -> bool {
    txn.state == TxnState::Trying && txn.last_response.is_none() && txn.unsent_cancel.is_none()
}
