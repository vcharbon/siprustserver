//! Peers over plain TCP, each address in a trust zone of its own: what is with a zone is
//! ended by that zone alone, and rebuilt from a record it is with it still.

use sip_message::SipMessage;
use sip_net::stream::TrustZone;
use sip_txn::{HomedSeed, Reoffer};

use super::*;

const HERS: &str = "192.0.2.7:49152";
const THEIRS: &str = "192.0.2.8:49152";

fn zone_of(address: std::net::IpAddr) -> TrustZone {
    TrustZone::new(&format!("zone-{address}")).expect("a name")
}

fn zone_at(address: &str) -> Option<TrustZone> {
    Some(zone_of(addr(address).ip()))
}

async fn layer_of_zones() -> Layer {
    let net = SimulatedSignalingNetwork::new(1);
    let opts = BindStreamOpts::new(BindUdpOpts::new(addr(B2BUA), 1_024));
    let endpoint = net.bind_stream(opts.zoned_by(Arc::new(zone_of))).await.expect("binds");
    let (txn, events) = TransactionLayer::spawn(endpoint, Arc::new(CustomParser::new()), config());
    Layer { net, txn, events }
}

/// Alice's INVITE as the record of its call states it, in `zone`.
async fn rebuilt(layer: &Layer, zone: Option<TrustZone>) {
    let request = request_of(&inbound_request("INVITE", "z9hG4bK-rebuilt", "rebuilt", None));
    let seed = TxnSeed::ServerInvite { request, to_tag: None, provisional: None, leg_id: None };
    let seed = HomedSeed { zone, ..seed.into() };
    assert_eq!(layer.txn.seed("w0|rebuilt|atag", vec![seed]).await.expect("open"), 1);
}

#[tokio::test(start_paused = true)]
async fn a_rebuilt_invite_is_cancelled_from_its_zone_alone() {
    let mut layer = layer_of_zones().await;
    rebuilt(&layer, zone_at(HERS)).await;
    let cancel = inbound_request("CANCEL", "z9hG4bK-rebuilt", "rebuilt", None);
    let mut other = layer.peer(THEIRS).await;
    other.write_all(&cancel).await.expect("writes");
    assert!(heard(&mut other).await.starts_with("SIP/2.0 481 "));
    assert!(!layer.cancelled());

    let mut caller = layer.peer(HERS).await;
    caller.write_all(&cancel).await.expect("writes");
    assert!(heard(&mut caller).await.starts_with("SIP/2.0 200 "));
    assert!(layer.cancelled());
}

/// Its record names no zone: whoever cancels it may be of any.
#[tokio::test(start_paused = true)]
async fn an_invite_whose_zone_is_not_known_is_cancelled_by_none() {
    let mut layer = layer_of_zones().await;
    rebuilt(&layer, None).await;
    let mut peer = layer.peer(HERS).await;
    let cancel = inbound_request("CANCEL", "z9hG4bK-rebuilt", "rebuilt", None);
    peer.write_all(&cancel).await.expect("writes");
    assert_eq!(heard(&mut peer).await, "", "its consumer's to answer");
    assert!(!layer.cancelled());
}

/// An answer of no zone is a front proxy's own word: the request it is for takes it.
#[tokio::test(start_paused = true)]
async fn a_request_is_answered_from_its_zone_or_by_a_proxy_of_none() {
    for (answering, taken) in [(zone_at(THEIRS), 0), (zone_at(HERS), 1), (None, 1)] {
        let mut layer = layer_of_zones().await;
        let _callee = layer.peer(HERS).await;
        let invite = request_of(&inbound_request("INVITE", "z9hG4bK-asked", "asked", None));
        let to = NextHop { address: addr(HERS), peer: None, zone: zone_at(HERS) };
        layer.txn.send_request_on(invite, to, TxnKind::Invite, HomeId::FIRST).await.expect("sent");
        let busy = response_bytes(486, "Busy Here", "INVITE", "z9hG4bK-asked", "asked", true);
        let busy = SipMessage::Response(parse_response(&busy));
        let said = format!("{answering:?}");
        let whose = (None, answering);
        let back = layer.txn.reoffer_on(busy, addr(THEIRS), HomeId::FIRST, whose).await;
        let as_expected = if taken == 1 { Reoffer::Matched } else { Reoffer::Unmatched };
        assert_eq!((back, layer.taken()), (Ok(as_expected), taken), "{said}");
    }
}
