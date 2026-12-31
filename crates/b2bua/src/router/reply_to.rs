//! Where the router's own answer to a request goes ([`reply_to`]).

use std::net::SocketAddr;

use sip_message::SipRequest;
use sip_txn::HomeId;

use super::wire::Wire;

/// Where an answer to `req`, received from `src` on the home at place `home`,
/// goes ([`answered_at`](sip_txn::TransactionLayer::answered_at)).
pub(super) fn reply_to(txn: &Wire, req: &SipRequest, (src, home): (SocketAddr, u8)) -> SocketAddr {
    txn.answered_at(req, src, HomeId::new(home))
}
