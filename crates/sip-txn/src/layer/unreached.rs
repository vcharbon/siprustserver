//! A request that never left, no connection to its peer opening (RFC 3261
//! §17.1.4, §18.4): its transaction ends at once instead of at Timer B or F.

use call::TxnTimeoutKind;
use sip_message::{Bytes, SipMessage};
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
        served.endpoint().install_unreached_tap(std::sync::Arc::new(move |message, _| {
            let _ = told.send(Unreached(message));
        }));
    }
    unreached
}

impl Owner {
    /// End the client transaction whose request `message` is and that nothing
    /// answered, told to the TU as [`TxnTimeoutKind::Unreachable`]. An ACK, a
    /// CANCEL and a response have none.
    pub(super) fn end_unreached(&mut self, Unreached(message): Unreached) {
        let Ok(SipMessage::Request(req)) = self.parser.parse_shared(message) else { return };
        let branch = req.top_via().branch().unwrap_or_default();
        let its = self
            .clients
            .get_mut(branch)
            .filter(|t| t.method == *req.method() && t.state == super::txn::TxnState::Trying);
        let Some(txn) = its else { return };
        txn.timeout_kind = TxnTimeoutKind::Unreachable;
        let timeout = txn.timeout_key.take();
        self.cancel_timer(timeout);
        self.fire_timeout(branch);
    }
}
