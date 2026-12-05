//! Calls at once on one called address under each correlation strategy, a
//! leg no call holds, and a retransmission after its call ended.

use std::sync::atomic::Ordering::Relaxed;

use sip_mux::{CallRouting, Correlation};
use sip_net::{BindUdpOpts, SignalingNetwork};

use crate::wire::{answer_and_hang_up, call_id, called, invite_to_called, recv, silent, Scene};

const CALLS: usize = 4;
const UNKEYED: &str = "5550100";

#[derive(Clone, Copy)]
enum Strategy {
    Header,
    ToUser,
    FromUser,
    CallId,
    RuriUser,
}

impl Strategy {
    fn correlation(self) -> Correlation {
        match self {
            Strategy::Header => Correlation::header("X-Corr"),
            Strategy::ToUser => Correlation::to_user(),
            Strategy::FromUser => Correlation::from_user(),
            Strategy::CallId => Correlation::call_id(r"^leg1-(.+)$").unwrap(),
            Strategy::RuriUser => Correlation::ruri_user(),
        }
    }

    /// The INVITE a system that carries `key` the strategy's way sends the
    /// called socket: every other user it names is one number for every call,
    /// and its Call-ID is its own unless the strategy reads the key there.
    fn invite(self, key: &str, call: usize) -> Vec<u8> {
        let own_call_id = format!("b2b-{call}@192.0.2.1");
        let from_user = format!("{key}@192.0.2.1");
        match self {
            Strategy::Header => {
                invite_to_called(UNKEYED, UNKEYED, &own_call_id, &format!("X-Corr: {key}\r\n"))
            }
            Strategy::ToUser => invite_to_called(UNKEYED, key, &own_call_id, ""),
            Strategy::FromUser => {
                let invite = invite_to_called(UNKEYED, UNKEYED, &own_call_id, "");
                let text = String::from_utf8(invite).unwrap();
                text.replace("5550199@192.0.2.1", &from_user).into_bytes()
            }
            Strategy::CallId => invite_to_called(UNKEYED, UNKEYED, &format!("leg1-{key}"), ""),
            Strategy::RuriUser => invite_to_called(key, UNKEYED, &own_call_id, ""),
        }
    }
}

fn key(call: usize) -> String {
    format!("555020{call}")
}

/// Calls at once, each with its receiver on the one called socket: the
/// system dials them in the reverse of their binding, and each INVITE, then
/// each request and response of its dialog, reaches its own call's receiver.
async fn calls_at_once_on_one_called_address(strategy: Strategy) {
    let scene = Scene::new(strategy.correlation()).await;
    let mut receivers = Vec::new();
    for call in 0..CALLS {
        let net = scene.core.network(CallRouting::new(key(call)).leg(called(), "bob"));
        receivers.push(net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap());
    }
    let invites: Vec<Vec<u8>> = (0..CALLS).map(|call| strategy.invite(&key(call), call)).collect();
    for invite in invites.iter().rev() {
        scene.sut_send(invite, called()).await;
    }
    for (receiver, invite) in receivers.iter().zip(&invites) {
        assert_eq!(call_id(&recv(receiver.as_ref()).await), call_id(invite));
        answer_and_hang_up(&scene, receiver.as_ref(), invite).await;
    }
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    drop(receivers);
    assert_eq!(scene.core.registry_size(), 0);
}

#[tokio::test(start_paused = true)]
async fn calls_at_once_on_one_called_address_by_header() {
    calls_at_once_on_one_called_address(Strategy::Header).await;
}

#[tokio::test(start_paused = true)]
async fn calls_at_once_on_one_called_address_by_to_user() {
    calls_at_once_on_one_called_address(Strategy::ToUser).await;
}

#[tokio::test(start_paused = true)]
async fn calls_at_once_on_one_called_address_by_from_user() {
    calls_at_once_on_one_called_address(Strategy::FromUser).await;
}

#[tokio::test(start_paused = true)]
async fn calls_at_once_on_one_called_address_by_call_id() {
    calls_at_once_on_one_called_address(Strategy::CallId).await;
}

#[tokio::test(start_paused = true)]
async fn calls_at_once_on_one_called_address_by_ruri_user() {
    calls_at_once_on_one_called_address(Strategy::RuriUser).await;
}

/// A leg dialling a number no call holds is an orphan, counted and handed
/// to no call. A retransmission of an ended call's INVITE reaches no later
/// call dialled on the same number: its Call-ID is held back, the datagram
/// counted `released`; the later call takes only its own INVITE.
#[tokio::test(start_paused = true)]
async fn an_orphan_and_a_late_retransmission_reach_no_call() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let number = "5550301";
    let ended = scene.core.network(CallRouting::new(number).leg(called(), "bob"));
    let first = ended.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    let first_invite = invite_to_called(number, UNKEYED, "first@192.0.2.1", "");
    scene.sut_send(&first_invite, called()).await;
    assert_eq!(call_id(&recv(first.as_ref()).await), "first@192.0.2.1");
    answer_and_hang_up(&scene, first.as_ref(), &first_invite).await;
    drop((first, ended));

    let later = scene.core.network(CallRouting::new(number).leg(called(), "bob"));
    let second = later.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
    scene.sut_send(&first_invite, called()).await;
    scene.sut_send(&invite_to_called("5550399", UNKEYED, "nobody@192.0.2.1", ""), called()).await;
    assert!(silent(second.as_ref()).await, "the later call took another call's leg");
    let stats = scene.core.stats();
    let orphans = (stats.orphan_released.load(Relaxed), stats.orphan_unknown_token.load(Relaxed));
    assert_eq!(orphans, (1, 1), "the retransmission held back, the unknown number");

    let second_invite = invite_to_called(number, UNKEYED, "second@192.0.2.1", "");
    scene.sut_send(&second_invite, called()).await;
    assert_eq!(call_id(&recv(second.as_ref()).await), "second@192.0.2.1");
    answer_and_hang_up(&scene, second.as_ref(), &second_invite).await;
    assert_eq!(scene.orphans(), 2);
}
