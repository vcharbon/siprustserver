//! Transactions rebuilt from a record that states whom each is with: that peer's to
//! answer, to cancel and to be answered on, from whatever connection it holds here, and
//! nobody else's.

use sip_net::PeerAt;
use sip_txn::{HomedSeed, Reoffer};

use super::*;

const HIS: &str = "192.0.2.7:49152";
const THEIRS: &str = "192.0.2.8:49152";
const CALL_REF: &str = "w0|rebuilt|atag";

/// `txn` with `box7`, the peer at [`HIS`].
fn his(txn: TxnSeed) -> HomedSeed {
    let peer = PeerAt {
        name: PeerName::new("box7").unwrap(),
        last_at: HIS.parse().ok(),
        or_on: Vec::new(),
    };
    HomedSeed { peer: Some(peer), ..txn.into() }
}

fn server_invite(id: &str) -> TxnSeed {
    let branch = format!("z9hG4bK-{id}");
    let request = request_of(&inbound_request("INVITE", &branch, id, None));
    TxnSeed::ServerInvite { request, to_tag: None, provisional: None, leg_id: None }
}

fn accepted(id: &str) -> TxnSeed {
    let ok = response_bytes(200, "OK", "INVITE", &format!("z9hG4bK-{id}"), id, true);
    TxnSeed::ServerAccepted { response: parse_response(&ok), leg_id: None }
}

fn rejected(id: &str) -> TxnSeed {
    let busy = response_bytes(486, "Busy Here", "INVITE", &format!("z9hG4bK-{id}"), id, true);
    TxnSeed::ServerRejected {
        response: parse_response(&busy),
        dest: addr(PEER),
        leg_id: None,
        bound_ms: None,
        awaits_ack: false,
    }
}

#[tokio::test(start_paused = true)]
async fn a_rebuilt_invite_is_cancelled_by_its_peer_alone() {
    let mut layer = Layer::new(config()).await;
    let seeds = vec![his(server_invite("rebuilt"))];
    assert_eq!(layer.txn.seed(CALL_REF, seeds).await.expect("open"), 1);
    let cancel = inbound_request("CANCEL", "z9hG4bK-rebuilt", "rebuilt", None);
    let mut other = layer.peer(THEIRS).await;
    other.write_all(&cancel).await.expect("writes");
    assert!(heard(&mut other).await.starts_with("SIP/2.0 481 "));
    assert!(!layer.cancelled());

    let mut caller = layer.peer(HIS).await;
    caller.write_all(&cancel).await.expect("writes");
    let answers = heard(&mut caller).await;
    assert!(answers.contains("SIP/2.0 200 ") && answers.contains("SIP/2.0 487 "), "{answers}");
    assert!(layer.cancelled());
    assert_eq!(heard(&mut other).await, "");
}

/// The answer of a rebuilt INVITE goes to its peer by name: on the connection it holds
/// here, not to whoever its Via names.
#[tokio::test(start_paused = true)]
async fn a_rebuilt_invite_is_answered_to_its_peer_alone() {
    let layer = Layer::new(config()).await;
    let mut caller = layer.peer(HIS).await;
    let mut other = layer.peer(THEIRS).await;
    let seeds = vec![his(server_invite("answered"))];
    assert_eq!(layer.txn.seed(CALL_REF, seeds).await.expect("open"), 1);
    let ok = response_bytes(200, "OK", "INVITE", "z9hG4bK-answered", "answered", true);
    layer.txn.send_response(parse_response(&ok), addr(PEER)).await.expect("sent");
    assert!(heard(&mut caller).await.starts_with("SIP/2.0 200 "));
    assert_eq!(heard(&mut other).await, "");
}

#[tokio::test(start_paused = true)]
async fn a_rebuilt_request_is_answered_by_its_peer_alone() {
    let mut layer = Layer::new(config()).await;
    let seed = TxnSeed::ClientInvite {
        invite: invite_with_cr_lg("w0|rebuilt", "rebuilt", "z9hG4bK-rebuilt", "b-1"),
        dest: HIS.parse().unwrap(),
        provisional: true,
        cancel: None,
        ack_ahead: None,
        bound_ms: None,
        invite_left_ms: None,
    };
    assert_eq!(layer.txn.seed("w0|rebuilt", vec![his(seed)]).await.expect("open"), 1);
    let busy = response_bytes(486, "Busy Here", "INVITE", "z9hG4bK-rebuilt", "rebuilt", true);
    let mut other = layer.peer(THEIRS).await;
    other.write_all(&busy).await.expect("writes");
    assert_eq!((heard(&mut other).await.as_str(), layer.taken()), ("", 0));
    assert_eq!(layer.txn.metrics().responses_of_another_peer(), 1);
    let mut callee = layer.peer(HIS).await;
    callee.write_all(&busy).await.expect("writes");
    heard(&mut callee).await;
    assert_eq!(layer.taken(), 1);
}

/// A rebuilt request is sent to its peer where it last wrote from, whoever is connected
/// from the address the request goes to.
#[tokio::test(start_paused = true)]
async fn a_rebuilt_request_goes_to_its_peer_alone() {
    let layer = Layer::new(config()).await;
    let mut callee = layer.peer(HIS).await;
    let mut other = layer.peer(THEIRS).await;
    let request = request_of(&inbound_request("OPTIONS", "z9hG4bK-asked", "asked", None));
    let seed = TxnSeed::ClientNonInvite { request, dest: THEIRS.parse().unwrap(), bound_ms: 2_000 };
    assert_eq!(layer.txn.seed(CALL_REF, vec![his(seed)]).await.expect("open"), 1);
    assert!(heard(&mut callee).await.starts_with("OPTIONS "));
    assert_eq!(heard(&mut other).await, "");
}

/// What holds the identity of a rebuilt transaction takes its final when it is of the
/// same peer, and nothing of it otherwise.
#[tokio::test(start_paused = true)]
async fn the_final_of_a_rebuilt_invite_goes_to_no_other_peers_transaction() {
    for (id, seed) in [("ok", accepted as fn(&str) -> TxnSeed), ("busy", rejected)] {
        let layer = Layer::new(config()).await;
        for (from, goes_in) in [(THEIRS, 0), (HIS, 1)] {
            let id = format!("{id}{goes_in}");
            let mut sender = layer.peer(from).await;
            let invite = inbound_request("INVITE", &format!("z9hG4bK-{id}"), &id, None);
            sender.write_all(&invite).await.expect("writes");
            assert!(heard(&mut sender).await.starts_with("SIP/2.0 100 "));
            let seeded = layer.txn.seed(CALL_REF, vec![his(seed(&id))]).await.expect("open");
            assert_eq!(seeded, goes_in, "{id}");
            let finals = heard(&mut sender).await;
            assert_eq!(finals.starts_with("SIP/2.0 "), goes_in == 1, "{id}: {finals}");
        }
    }
}

/// A message handed back is its sender's: the transaction of the one takes it, and the
/// transaction of another does not.
#[tokio::test(start_paused = true)]
async fn a_response_handed_back_is_of_the_peer_that_sent_it() {
    let mut layer = Layer::new(config()).await;
    let mut callee = layer.peer(HIS).await;
    let invite = request_of(&inbound_request("INVITE", "z9hG4bK-back", "back", None));
    layer.txn.send_request(invite, HIS.parse().unwrap(), TxnKind::Invite).await.expect("sent");
    heard(&mut callee).await;
    let busy = response_bytes(486, "Busy Here", "INVITE", "z9hG4bK-back", "back", true);
    let busy = sip_message::SipMessage::Response(parse_response(&busy));
    for (name, from, taken) in [("box8", THEIRS, 0), ("box7", HIS, 1)] {
        let at: std::net::SocketAddr = from.parse().unwrap();
        let sender =
            PeerAt { name: PeerName::new(name).unwrap(), last_at: Some(at), or_on: Vec::new() };
        let back =
            layer.txn.reoffer_on(busy.clone(), at, HomeId::FIRST, (Some(sender), None)).await;
        let as_expected = if taken == 1 { Reoffer::Matched } else { Reoffer::Unmatched };
        assert_eq!((back, layer.taken()), (Ok(as_expected), taken), "{name}");
    }
    assert!(heard(&mut callee).await.starts_with("ACK "));
}
