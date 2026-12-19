//! Two networks' INVITEs of one identity (Call-ID, From-tag and CSeq number,
//! each on its own branch and sent-by), each on its home and cancelled
//! there, their CANCELs' answers held at the B2BUA's bound: a release naming
//! a home sends that home's answers and no other's, which wait for their own
//! release or their bound.

use sip_message::SipMessage;
use sip_txn::{CancelledInvite, HomeId, TransactionConfig};

use super::*;
use crate::common::{addr, elapse_ms};

const SHARED: &str = "shared@198.51.100.10";
const PEER_CALL: (&str, &str) = ("z9hG4bK-collision-peer", SHARED);
const OTHER_CALL: (&str, &str) = ("z9hG4bK-collision-other", SHARED);

/// Which network cancels first.
#[derive(Clone, Copy, PartialEq, Eq)]
enum First {
    Peer,
    Other,
}

/// Where the cancelled INVITEs stand: out of dialog at CSeq 1, or
/// re-INVITEs at CSeq 2 of the dialogs [`establish`] set up.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Invites {
    Initial,
    Reinvite,
}

impl Invites {
    fn cseq(self) -> u32 {
        match self {
            Invites::Initial => 1,
            Invites::Reinvite => 2,
        }
    }

    fn to_tag(self) -> Option<&'static str> {
        (self == Invites::Reinvite).then_some("node")
    }
}

/// The party at `from`, its home and its INVITE's branch and Call-ID.
#[derive(Clone, Copy)]
struct Party {
    from: &'static str,
    home: &'static str,
    call: (&'static str, &'static str),
}

const THE_PEER: Party = Party { from: PEER, home: SECOND, call: PEER_CALL };
const THE_OTHER: Party = Party { from: OTHER, home: FIRST, call: OTHER_CALL };

impl Node {
    async fn send_by(&self, party: Party, raw: &str) {
        match party.from {
            PEER => self.send(party.home, raw).await,
            _ => self.send_as_other(party.home, raw).await,
        }
    }

    fn received_by(&self, party: Party) -> Vec<(SocketAddr, SipMessage)> {
        match party.from {
            PEER => self.received(),
            _ => self.other_received(),
        }
    }

    /// The TU answers `party`'s request of `method` and `cseq` on its home.
    async fn answer(&self, party: Party, status: (u16, &str), request: (&str, u32)) {
        let answer = node_response_on(party.home, party.from, status, request, party.call);
        self.txn.send_response(answer, addr(party.from)).await.unwrap();
    }
}

/// Each party's dialog under the To-tag `node`: its INVITE, the TU's 200
/// and its ACK.
async fn establish(node: &mut Node) {
    for party in [THE_PEER, THE_OTHER] {
        let party = Party { call: ("z9hG4bK-collision-initial", party.call.1), ..party };
        let invite = party_request(party.from, "INVITE", party.home, party.call, None);
        node.send_by(party, &invite).await;
        elapse_ms(10).await;
        node.answer(party, (200, "OK"), ("INVITE", 1)).await;
        elapse_ms(10).await;
        assert_eq!(wire_of(&node.received_by(party)), ["200 INVITE"]);
        let ack_call = ("z9hG4bK-collision-ack", party.call.1);
        let ack = party_request(party.from, "ACK", party.home, ack_call, Some("node"));
        node.send_by(party, &ack).await;
    }
    elapse_ms(10).await;
    let _ = node.events();
}

/// A node holding the answers to the peer's CANCEL on the second home and
/// to the other party's on the first, each INVITE standing as `invites`
/// says.
async fn both_cancelled(
    scenario: &str,
    config: TransactionConfig,
    invites: Invites,
    first: First,
) -> Node {
    let mut node = Node::spawn_with(scenario, config).await;
    if invites == Invites::Reinvite {
        establish(&mut node).await;
    }
    let (cseq, to_tag) = (invites.cseq(), invites.to_tag());
    for party in [THE_PEER, THE_OTHER] {
        let invite = party_request_at(party.from, ("INVITE", cseq), party.home, party.call, to_tag);
        node.send_by(party, &invite).await;
    }
    elapse_ms(10).await;
    assert_eq!(node.handed_up().len(), 2, "both INVITEs handed up");
    for party in [THE_PEER, THE_OTHER] {
        node.answer(party, (180, "Ringing"), ("INVITE", cseq)).await;
    }
    elapse_ms(10).await;
    for party in [THE_PEER, THE_OTHER] {
        assert_eq!(wire_of(&node.received_by(party)), ["180 INVITE"]);
    }
    let order = match first {
        First::Peer => [THE_PEER, THE_OTHER],
        First::Other => [THE_OTHER, THE_PEER],
    };
    for party in order {
        let cancel = party_request_at(party.from, ("CANCEL", cseq), party.home, party.call, to_tag);
        node.send_by(party, &cancel).await;
        elapse_ms(10).await;
    }
    let homes: Vec<HomeId> = node.events().iter().filter_map(cancelled_on).collect();
    assert_eq!(homes, [order_home(order[0]), order_home(order[1])], "each named by its home");
    assert!(node.received().is_empty() && node.other_received().is_empty(), "the answers held");
    node
}

fn order_home(party: Party) -> HomeId {
    if party.home == SECOND {
        ON_SECOND
    } else {
        HomeId::FIRST
    }
}

/// The home a `Cancelled` event names.
fn cancelled_on(event: &TransactionEvent) -> Option<HomeId> {
    match event {
        TransactionEvent::Cancelled { home, .. } => Some(*home),
        _ => None,
    }
}

/// Each party ACKs its 487, of CSeq `cseq`, and nothing more leaves; the
/// dialogs of re-INVITEs end with each party's BYE.
async fn end_both(node: Node, invites: Invites) {
    let cseq = invites.cseq();
    for party in [THE_PEER, THE_OTHER] {
        let ack = party_request_at(party.from, ("ACK", cseq), party.home, party.call, Some("node"));
        node.send_by(party, &ack).await;
    }
    elapse_ms(2_000).await;
    assert!(node.received().is_empty() && node.other_received().is_empty(), "the ACKs end G");
    if invites == Invites::Reinvite {
        for party in [THE_PEER, THE_OTHER] {
            let bye_call = ("z9hG4bK-collision-bye", party.call.1);
            let bye = party_request_at(party.from, ("BYE", 3), party.home, bye_call, Some("node"));
            node.send_by(party, &bye).await;
            elapse_ms(10).await;
            let party = Party { call: bye_call, ..party };
            node.answer(party, (200, "OK"), ("BYE", 3)).await;
            elapse_ms(10).await;
            assert_eq!(wire_of(&node.received_by(party)), ["200 BYE"]);
        }
    }
    node.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_release_naming_the_second_home_sends_its_answers_and_the_firsts_wait_their_bound() {
    let mut node =
        both_cancelled("homes-collision-peer-first", held(), Invites::Initial, First::Peer).await;
    let release = node.txn.release_cancel_on(SHARED, "peer", 1, CancelledInvite::End, ON_SECOND);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let peer = node.received();
    assert_eq!(wire_of(&peer), ["200 CANCEL", "487 INVITE"], "the peer's answers, released");
    assert_all_from_second(&peer);
    assert!(node.other_received().is_empty(), "the other network's wait for their bound");

    elapse_ms(200).await;
    let other = node.other_received();
    assert_eq!(wire_of(&other), ["200 CANCEL", "487 INVITE"], "at the bound");
    assert_all_from(FIRST, &other);
    assert!(node.received().is_empty());
    let _ = node.events();
    end_both(node, Invites::Initial).await;
}

#[tokio::test(start_paused = true)]
async fn the_release_naming_the_first_home_sends_its_answers_and_the_seconds_wait_their_own() {
    let mut node =
        both_cancelled("homes-collision-other-first", held(), Invites::Initial, First::Other).await;
    let release = node.txn.release_cancel(SHARED, "peer", 1, CancelledInvite::End);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let other = node.other_received();
    assert_eq!(wire_of(&other), ["200 CANCEL", "487 INVITE"], "the other's answers, released");
    assert_all_from(FIRST, &other);
    assert!(node.received().is_empty(), "the peer's wait for their own release");

    let release = node.txn.release_cancel_on(SHARED, "peer", 1, CancelledInvite::End, ON_SECOND);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let peer = node.received();
    assert_eq!(wire_of(&peer), ["200 CANCEL", "487 INVITE"]);
    assert_all_from_second(&peer);
    assert!(node.other_received().is_empty());
    let _ = node.events();
    end_both(node, Invites::Initial).await;
}

#[tokio::test(start_paused = true)]
async fn a_re_invite_left_open_takes_its_487_at_the_release_naming_its_home() {
    let open = TransactionConfig { consumer_ends_cancelled_reinvite: true, ..held() };
    let mut node =
        both_cancelled("homes-collision-reinvite", open, Invites::Reinvite, First::Peer).await;
    let release = node.txn.release_cancel_on(SHARED, "peer", 2, CancelledInvite::End, ON_SECOND);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let peer = node.received();
    assert_eq!(wire_of(&peer), ["200 CANCEL", "487 INVITE"], "the 487 at the release");
    assert_all_from_second(&peer);
    assert!(node.other_received().is_empty());

    elapse_ms(200).await;
    let other_ok = node.other_received();
    assert_eq!(wire_of(&other_ok), ["200 CANCEL"], "the other's 200 alone at the bound");
    assert_all_from(FIRST, &other_ok);
    let release = node.txn.release_cancel(SHARED, "peer", 2, CancelledInvite::End);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let other = node.other_received();
    assert_eq!(wire_of(&other), ["487 INVITE"], "the other's 487 at its own release");
    assert_all_from(FIRST, &other);
    assert!(node.received().is_empty());
    let _ = node.events();
    end_both(node, Invites::Reinvite).await;
}

#[tokio::test(start_paused = true)]
async fn a_re_invite_left_open_on_the_second_home_takes_its_200_alone_from_it_at_the_bound() {
    let open = TransactionConfig { consumer_ends_cancelled_reinvite: true, ..held() };
    let mut node =
        both_cancelled("homes-collision-reinvite-second", open, Invites::Reinvite, First::Other)
            .await;
    let release = node.txn.release_cancel(SHARED, "peer", 2, CancelledInvite::End);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let other = node.other_received();
    assert_eq!(wire_of(&other), ["200 CANCEL", "487 INVITE"], "the 487 at the release");
    assert_all_from(FIRST, &other);
    assert!(node.received().is_empty());

    elapse_ms(200).await;
    let peer_ok = node.received();
    assert_eq!(wire_of(&peer_ok), ["200 CANCEL"], "the peer's 200 alone at the bound");
    assert_all_from_second(&peer_ok);
    let release = node.txn.release_cancel_on(SHARED, "peer", 2, CancelledInvite::End, ON_SECOND);
    assert_eq!(release.await, Ok(true));
    elapse_ms(10).await;
    let peer = node.received();
    assert_eq!(wire_of(&peer), ["487 INVITE"], "the peer's 487 at its own release");
    assert_all_from_second(&peer);
    assert!(node.other_received().is_empty());
    let _ = node.events();
    end_both(node, Invites::Reinvite).await;
}
