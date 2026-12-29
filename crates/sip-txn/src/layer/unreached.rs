//! A request that reached nobody, no connection to its peer opening (RFC 3261
//! §17.1.4, §18.4): its transaction ends at once instead of at Timer B or F. This
//! node's own transport says so, or the front proxy that opens its connections, in the
//! 503 it answers in the place of the peer (§16.9).

use call::TxnTimeoutKind;
use sip_message::generators::generate_ack_for_non_2xx;
use sip_message::{Bytes, Method, SipMessage, SipResponse};
use tokio::sync::mpsc;

use super::home::Homes;
use super::owner::Owner;

/// A message a home took and could not send.
pub(super) struct Unreached(Bytes);

/// What every home of `homes` takes and cannot send, from now on: one entry at
/// most for each message the owner sent, taken ahead of its next command.
pub(super) fn watch(homes: &Homes) -> mpsc::UnboundedReceiver<Unreached> {
    let (told, unreached) = mpsc::unbounded_channel();
    for served in homes.iter() {
        let told = told.clone();
        served.endpoint().install_unreached_tap(std::sync::Arc::new(
            move |unsent: sip_net::Unsent| {
                let _ = told.send(Unreached(unsent.message));
            },
        ));
    }
    unreached
}

impl Owner {
    /// End the client transaction whose request `message` is and that nothing
    /// answered, told to the TU as [`TxnTimeoutKind::Unreachable`]. An ACK, a
    /// CANCEL and a response have none.
    pub(super) fn end_unreached(&mut self, Unreached(message): Unreached) {
        let Ok(SipMessage::Request(req)) = self.parser.parse_shared(message) else { return };
        self.end_waiting(req.top_via().branch().unwrap_or_default(), req.method());
    }

    fn end_waiting(&mut self, branch: &str, method: &Method) {
        let its = self
            .clients
            .get_mut(branch)
            .filter(|t| t.method == *method && t.state == super::txn::TxnState::Trying);
        let Some(txn) = its else { return };
        txn.timeout_kind = TxnTimeoutKind::Unreachable;
        let timeout = txn.timeout_key.take();
        self.cancel_timer(timeout);
        self.fire_timeout(branch);
    }

    /// Take `resp`, by which the front proxy says that a request of this node reached
    /// nobody: the client transaction it answers ends as in
    /// [`end_unreached`](Self::end_unreached), its INVITE's 503 ACKed (RFC 3261
    /// §17.1.1.3). One that answers a CANCEL, or nothing that waits here, is nobody's.
    pub(super) async fn take_unreached(&mut self, homes: &Homes, resp: SipResponse) {
        let branch = resp.top_via().branch().unwrap_or_default();
        let method = resp.cseq().method();
        let its = self.clients.get(branch).filter(|t| t.method == *method);
        let Some(txn) = its else { return };
        let to = txn.destination.map(|at| txn.hop(at));
        if let (Some(invite), Some(to)) = (&txn.original_request, to) {
            if let Ok(ack) = generate_ack_for_non_2xx(invite, &resp, &[]) {
                let homed = (homes, txn.home);
                self.send_buffer(homed, resp.call_id().as_str(), ack.image(), to).await;
            }
        }
        self.end_waiting(branch, method);
    }
}
