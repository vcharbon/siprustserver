//! What a transaction with one peer still sends and takes late: once its call was
//! released, once its answers were held, once it left, or rebuilt from a record.

use sip_txn::{CancelledInvite, Reoffer};

use super::*;

const HIS: &str = "192.0.2.7:49152";
const THEIRS: &str = "192.0.2.8:49152";

/// How many messages starting with `start` are in `heard`.
fn count(heard: &str, start: &str) -> usize {
    heard.lines().filter(|line| line.starts_with(start)).count()
}

/// Two peers cancel an INVITE each on one identity: the consumer that releases the
/// answers of one releases none of the other's.
#[tokio::test(start_paused = true)]
async fn the_answers_held_for_a_cancel_are_released_for_the_peer_that_sent_it() {
    for in_dialog in [None, Some("btag")] {
        let bound = TransactionConfig { cancel_bound_ms: 5_000, ..config() };
        let layer = Layer::new(bound).await;
        let mut caller = layer.peer(HIS).await;
        let mut other = layer.peer(THEIRS).await;
        let from = |method: &str, whose: &str| {
            inbound_request(method, &format!("z9hG4bK-{whose}"), "same", in_dialog)
        };
        caller.write_all(&from("INVITE", "his")).await.expect("writes");
        other.write_all(&from("INVITE", "theirs")).await.expect("writes");
        heard(&mut caller).await;
        heard(&mut other).await;
        other.write_all(&from("CANCEL", "theirs")).await.expect("writes");
        elapse_ms(5).await;
        caller.write_all(&from("CANCEL", "his")).await.expect("writes");
        elapse_ms(5).await;
        for (peer, name) in [(&mut other, "box8"), (&mut caller, "box7")] {
            let (end, peers) = (CancelledInvite::End, Some(name.into()));
            let request = request_of(&from("CANCEL", "his"));
            let tag = request.from().tag().expect("tagged").to_string();
            let released =
                layer.txn.release_cancel_from("same", &tag, 1, end, HomeId::FIRST, peers).await;
            assert!(released.expect("served"), "{name}");
            let answers = heard(peer).await;
            assert_eq!(count(&answers, "SIP/2.0 200 "), 1, "{name}: {answers}");
            assert!(count(&answers, "SIP/2.0 487 ") >= 1, "{name}: {answers}");
        }
    }
}

/// The CANCEL of an INVITE long answered draws its 200 again for the peer that
/// sent it alone: from another it names nothing, which is the consumer's to answer.
#[tokio::test(start_paused = true)]
async fn a_late_cancel_of_another_peer_draws_nothing_of_the_callers() {
    let mut layer = Layer::new(config()).await;
    let mut caller = layer.peer(HIS).await;
    let mut other = layer.peer(THEIRS).await;
    let of = |method: &str, tag| inbound_request(method, "z9hG4bK-gone", "gone", tag);
    caller.write_all(&of("INVITE", None)).await.expect("writes");
    heard(&mut caller).await;
    caller.write_all(&of("CANCEL", None)).await.expect("writes");
    heard(&mut caller).await;
    caller.write_all(&of("ACK", Some("btag"))).await.expect("writes");
    elapse_ms(8_000).await;
    assert_eq!(layer.txn.metrics().active_transactions(), 0);
    layer.cancelled();

    caller.write_all(&of("CANCEL", None)).await.expect("writes");
    let answers = heard(&mut caller).await;
    assert_eq!((count(&answers, "SIP/2.0 200 "), layer.taken()), (1, 0), "{answers}");
    other.write_all(&of("CANCEL", None)).await.expect("writes");
    let answers = heard(&mut other).await;
    assert_eq!((answers.as_str(), layer.taken()), ("", 1));
}

/// The layer ends alone what a released call left: the ACK and the BYE of a 2xx go
/// to the peer that sent it, though its Contact names where another is.
#[tokio::test(start_paused = true)]
async fn a_late_2xx_is_acknowledged_and_ended_with_the_peer_that_sent_it() {
    let layer = Layer::new(config()).await;
    let mut callee = layer.peer(HIS).await;
    let mut other = layer.peer(THEIRS).await;
    let (call_ref, branch) = ("w0|late", "z9hG4bK-late");
    let invite = invite_with_cr_lg(call_ref, "late", branch, "b-1");
    layer.txn.send_request(invite, HIS.parse().unwrap(), TxnKind::Invite).await.expect("sent");
    assert_eq!(count(&heard(&mut callee).await, "INVITE "), 1);
    layer.txn.cancel_txns_for_call(call_ref).await.expect("open");
    let ok = response_bytes(200, "OK", "INVITE", branch, "late", true);
    let ok = String::from_utf8(ok).expect("text");
    let ok = ok.replace(&format!("sip:peer@{PEER}"), &format!("sip:peer@{THEIRS}"));
    for copy in 0..2 {
        callee.write_all(ok.as_bytes()).await.expect("writes");
        let taken = heard(&mut callee).await;
        assert_eq!(count(&taken, "ACK "), 1, "copy {copy}: {taken}");
        assert_eq!(count(&taken, "BYE "), 1 - copy, "copy {copy}: {taken}");
        elapse_ms(1_000).await;
    }
    assert_eq!(heard(&mut other).await, "");
}

/// A 2xx handed up while its call held the INVITE and handed back once the call
/// released it is ended with the peer that sent it, and no answer of another peer
/// is counted.
#[tokio::test(start_paused = true)]
async fn a_2xx_handed_back_is_acknowledged_and_ended_with_the_peer_that_sent_it() {
    let layer = Layer::new(config()).await;
    let mut callee = layer.peer(HIS).await;
    let (call_ref, branch) = ("w0|back", "z9hG4bK-handed");
    let invite = invite_with_cr_lg(call_ref, "back", branch, "b-1");
    layer.txn.send_request(invite, HIS.parse().unwrap(), TxnKind::Invite).await.expect("sent");
    heard(&mut callee).await;
    let ok = response_bytes(200, "OK", "INVITE", branch, "back", true);
    callee.write_all(&ok).await.expect("writes");
    assert_eq!(heard(&mut callee).await, "", "the call holds the INVITE");

    layer.txn.cancel_txns_for_call(call_ref).await.expect("open");
    layer.txn.take_back_2xx(parse_response(&ok)).await.expect("open");
    let taken = heard(&mut callee).await;
    assert_eq!((count(&taken, "ACK "), count(&taken, "BYE ")), (1, 1), "{taken}");
    assert_eq!(layer.txn.metrics().responses_of_another_peer(), 0);
}

/// A CANCEL that waits for the first provisional goes, and goes again, to the peer
/// its INVITE went to.
#[tokio::test(start_paused = true)]
async fn a_cancel_that_waited_goes_to_the_peer_of_its_invite() {
    let layer = Layer::new(config()).await;
    let mut callee = layer.peer(HIS).await;
    let mut other = layer.peer(THEIRS).await;
    let of = |method: &str| request_of(&inbound_request(method, "z9hG4bK-held", "held", None));
    let send = |method: &str, to: &str| {
        layer.txn.send_request(of(method), to.parse().unwrap(), TxnKind::Invite)
    };
    send("INVITE", HIS).await.expect("sent");
    send("CANCEL", THEIRS).await.expect("held");
    assert_eq!(count(&heard(&mut callee).await, "CANCEL "), 0, "nothing answered yet");
    let ringing = response_bytes(180, "Ringing", "INVITE", "z9hG4bK-held", "held", true);
    callee.write_all(&ringing).await.expect("writes");
    assert_eq!(count(&heard(&mut callee).await, "CANCEL "), 1);
    assert_eq!(heard(&mut other).await, "");
}

/// A client INVITE rebuilt from a record that names no peer: nobody's answer is taken
/// for it, handed back or from the wire.
#[tokio::test(start_paused = true)]
async fn a_request_whose_peer_is_not_known_is_answered_by_none() {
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
    assert_eq!(layer.txn.seed("w0|rebuilt", vec![seed]).await.expect("open"), 1);
    let mut callee = layer.peer(HIS).await;
    let busy = response_bytes(486, "Busy Here", "INVITE", "z9hG4bK-rebuilt", "rebuilt", true);
    callee.write_all(&busy).await.expect("writes");
    assert_eq!((heard(&mut callee).await.as_str(), layer.taken()), ("", 0));
    assert_eq!(layer.txn.metrics().responses_of_another_peer(), 1);
}

/// A response handed back tells no peer: a request that went to one takes it not.
#[tokio::test(start_paused = true)]
async fn a_response_handed_back_answers_no_request_of_a_known_peer() {
    let mut layer = Layer::new(config()).await;
    let mut callee = layer.peer(HIS).await;
    let invite = request_of(&inbound_request("INVITE", "z9hG4bK-back", "back", None));
    layer.txn.send_request(invite, HIS.parse().unwrap(), TxnKind::Invite).await.expect("sent");
    heard(&mut callee).await;
    let busy = response_bytes(486, "Busy Here", "INVITE", "z9hG4bK-back", "back", true);
    let busy = sip_message::SipMessage::Response(parse_response(&busy));
    let taken = layer.txn.reoffer(busy, THEIRS.parse().unwrap()).await.expect("open");
    assert_eq!((taken, layer.taken()), (Reoffer::Unmatched, 0));
    assert_eq!(heard(&mut callee).await, "", "no ACK leaves");
}
