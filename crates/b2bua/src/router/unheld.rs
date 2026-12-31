//! A response to a request of ours whose call this node does not hold — no
//! live copy, no replica it may serve — answered as an unknown dialog would be
//! (ADR-0055 §4, [`b2bua_core::unheld_response`]): a 2xx is ACKed and BYEd, a
//! non-2xx INVITE final ACKed at the Request-URI its via-extension states, so
//! the peer stops retransmitting it (RFC 3261 §13.3.1.4, §17.2.1). A response
//! to a request this node sent is its transaction layer's: the layer ACKed a
//! non-2xx as it arrived (§17.1.1.3), and a 2xx it handed up to a call
//! released before its turn is handed back to it (ADR-0034). An
//! INVITE final no client transaction here matched, on a call this node
//! holds, that names no leg or dialog this node holds, is answered the same
//! way. Every copy of one final is answered through the node's book
//! ([`super::unheld_book`], ADR-0063 §2).

use std::net::SocketAddr;

use b2bua_sdk::event::CallEvent;
use sip_ids::TurnIds;
use sip_message::{Method, SipMessage, SipResponse};
use sip_net::PeerAt;
use sip_txn::{HomeId, NextHop};

use super::dialled_peer::sender_of;
use super::wire::Wire;
use super::RouterCtx;
use crate::effects::{OutboundBody, OutboundTxnMode};

/// Send what `resp`, received from `src` on the home at place `home`, is owed
/// with no call to hold it, from that home (ADR-0080), to `peer`, the
/// authenticated one that sent it, and to no other. `ids` draws the branches.
/// A response to a request this node sent is its transaction layer's, though the request
/// keeps the Via of the lost node it was taken over from: a non-2xx one that matched a
/// client transaction (`matched_client_txn`), a 2xx to an INVITE the layer takes back.
pub(super) async fn answer(
    ctx: &RouterCtx,
    (resp, matched_client_txn): (&SipResponse, bool),
    (src, home, peer): (SocketAddr, u8, Option<PeerAt>),
    ids: &mut TurnIds,
) {
    let taken_back = hand_back(&ctx.txn, resp).await;
    let refused = matched_client_txn && resp.status() >= 300;
    if taken_back || refused || ctx.config.home_stated_by(resp.top_via()).is_some() {
        return;
    }
    let from = (src.ip().to_string(), src.port());
    let now_ms = ctx.clock.now_ms();
    let arrived_on = (&ctx.config, ctx.config.home_name(home));
    let Some(answer) =
        b2bua_core::unheld_response::answer_unheld_response_on(arrived_on, resp, from, ids, now_ms)
    else {
        return;
    };
    for eff in super::unheld_book::admitted(ctx, answer, now_ms) {
        let Some(dest) = hop_of(&eff.destination, peer.as_ref()) else { continue };
        let OutboundBody::Request(req) = &eff.body else { continue };
        ctx.metrics.record_request_out(req.method().as_str());
        let home = HomeId::new(home);
        match eff.mode {
            OutboundTxnMode::NewClient(kind) => {
                let _ = ctx.txn.send_request_on(req.clone(), dest, kind, home).await;
            }
            _ => {
                let (call_id, image) = (req.call_id().as_str(), req.image().to_vec());
                let _ = ctx.txn.send_raw_on(call_id, image, dest, home).await;
            }
        }
    }
}

/// Hand `resp`, a response `txn` handed up for a call no longer here, back to
/// it when it is a 2xx to an INVITE: its ACK is the layer's once the call
/// released the INVITE's transaction ([`take_back_2xx`](sip_txn::TransactionLayer::take_back_2xx)).
/// Any other response is owed nothing. Returns whether the layer took it.
pub(super) async fn hand_back(txn: &Wire, resp: &SipResponse) -> bool {
    (200..300).contains(&resp.status())
        && resp.cseq().method() == Method::Invite
        && txn.take_back_2xx(resp.clone()).await.unwrap_or(false)
}

/// Where a request owed to a response goes: to `stated`, the address the response
/// names, and to `peer` alone where one sent it, back to where that one wrote from when
/// what the response names is no IP address. `None` where that leads nowhere.
fn hop_of(stated: &(String, u16), peer: Option<&PeerAt>) -> Option<NextHop> {
    let address = sip_net::ip_socket_addr(&stated.0, stated.1).or_else(|| peer?.last_at)?;
    Some(NextHop { address, peer: peer.cloned(), zone: None })
}

/// Send what `event` is owed when it is a final to an INVITE that matched
/// none of this node's client transactions (`matched_client_txn` false) on a
/// call this node holds, whose dialog gate found no leg or dialog for it: a
/// leg the call's other owner dialled, its responses reaching this node as
/// the call's primary (ADR-0055 §8). It is answered as for a call this node
/// does not hold (ADR-0055 §12): a non-2xx ACKed, a 2xx ACKed and its dialog
/// BYEd; any other response is owed nothing here.
pub(super) async fn answer_unheld_final(
    ctx: &RouterCtx,
    event: &CallEvent,
    matched_client_txn: bool,
    ids: &mut TurnIds,
) {
    let CallEvent::Sip { message, src, home, .. } = event else { return };
    let SipMessage::Response(resp) = message.as_ref() else { return };
    if matched_client_txn || resp.status() < 200 || resp.cseq().method() != Method::Invite {
        return;
    }
    answer(ctx, (resp, false), (*src, *home, sender_of(event)), ids).await;
}

#[cfg(test)]
mod tests {
    use sip_net::stream::PeerName;

    use super::*;

    #[test]
    fn what_a_peers_response_is_owed_goes_to_that_peer_alone() {
        let src: SocketAddr = "192.0.2.7:49152".parse().unwrap();
        let elsewhere = ("192.0.2.8".to_string(), 5061);
        let named = ("callee.example.com".to_string(), 5061);
        let toward = |stated, named: Option<&str>| {
            let peer = |name| PeerAt {
                name: PeerName::new(name).unwrap(),
                last_at: Some(src),
                or_on: Vec::new(),
            };
            let peer = named.map(peer);
            hop_of(stated, peer.as_ref())
                .map(|hop| (hop.address.to_string(), hop.peer.map(|peer| peer.name.to_string())))
        };
        let him = || Some("box7".to_string());
        assert_eq!(toward(&elsewhere, Some("box7")), Some(("192.0.2.8:5061".into(), him())));
        assert_eq!(toward(&named, Some("box7")), Some(("192.0.2.7:49152".into(), him())));
        assert_eq!(toward(&elsewhere, None), Some(("192.0.2.8:5061".into(), None)));
        assert_eq!(toward(&named, None), None);
    }
}
