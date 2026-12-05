//! Calls at once whose callers share one caller socket and whose callees
//! share one called socket, through a system that keeps each call's Call-ID
//! (a proxy) or replaces it (a B2BUA).

use std::net::SocketAddr;

use sip_message::sniff::header_value;
use sip_mux::{CallRouting, Correlation};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};

use crate::wire::{
    call_id, called, callers, first_line, in_dialog, recv, response, Request, Scene,
};

const CALLS: usize = 4;

/// The Request-URI each caller dials at the system.
const DIALLED: &str = "sip:5550100@192.0.2.1";

/// The system: it relays what one side sends to the other, its own Call-ID
/// on the called side unless it keeps the caller's.
struct Relay {
    keeps_call_id: bool,
}

impl Relay {
    fn called_side(&self, caller_call_id: &str) -> String {
        if self.keeps_call_id {
            caller_call_id.to_string()
        } else {
            format!("b2b-{caller_call_id}")
        }
    }

    /// The next datagram the system takes, relayed to `to` with the Call-ID
    /// of the other side; a call's INVITE is retargeted to the called socket.
    async fn relay(&self, scene: &Scene, to: SocketAddr, toward_called: bool) -> Vec<u8> {
        let taken = scene.sut_recv().await;
        let id = call_id(&taken);
        let other = if toward_called {
            self.called_side(&id)
        } else {
            id.strip_prefix("b2b-").unwrap_or(&id).to_string()
        };
        let text = String::from_utf8(taken).unwrap();
        let text = text.replacen(&format!("{DIALLED} "), &format!("sip:5550100@{} ", called()), 1);
        let relayed = text.replace(&format!("Call-ID: {id}"), &format!("Call-ID: {other}"));
        scene.sut_send(relayed.as_bytes(), to).await;
        relayed.into_bytes()
    }
}

fn caller_invite(call: usize) -> Vec<u8> {
    Request {
        method: "INVITE",
        ruri: DIALLED,
        via: callers(),
        call_id: &format!("call{call}@192.0.2.10"),
        cseq: 1,
        from: "sip:5550199@192.0.2.10",
        to: "sip:5550100@192.0.2.1",
        to_tag: None,
        extra: &format!("X-Corr: key{call}\r\n"),
    }
    .wire()
}

/// Each call's caller INVITEs through the system, its callee answers, the
/// caller ACKs and hangs up: every datagram reaches its own call's endpoint
/// on the shared sockets, none is an orphan, nothing stays registered.
async fn calls_at_once_through(relay: Relay) {
    let scene = Scene::new(Correlation::header("X-Corr")).await;
    let mut calls: Vec<(Box<dyn UdpEndpoint>, Box<dyn UdpEndpoint>)> = Vec::new();
    for call in 0..CALLS {
        let net = scene.core.network(CallRouting::new(format!("key{call}")).leg(called(), "bob"));
        let alice = net.bind_udp(BindUdpOpts::new(callers(), 16)).await.unwrap();
        let bob = net.bind_udp(BindUdpOpts::new(called(), 16)).await.unwrap();
        calls.push((alice, bob));
    }
    for (call, (alice, _)) in calls.iter().enumerate().rev() {
        alice.send_to(&caller_invite(call), scene.sut.local_addr()).await.unwrap();
        relay.relay(&scene, called(), true).await;
    }
    for (call, (alice, bob)) in calls.iter().enumerate() {
        let invite = recv(bob.as_ref()).await;
        assert_eq!(header_value(&invite, "X-Corr"), Some(format!("key{call}")));
        assert_eq!(call_id(&invite), relay.called_side(&format!("call{call}@192.0.2.10")));
        bob.send_to(&response(&invite, 200, "b1"), scene.sut.local_addr()).await.unwrap();
        relay.relay(&scene, callers(), false).await;
        let ok = recv(alice.as_ref()).await;
        assert_eq!(
            (first_line(&ok), call_id(&ok)),
            ("SIP/2.0 200 OK".into(), format!("call{call}@192.0.2.10"))
        );

        let caller_side = caller_invite(call);
        let sut = scene.sut.local_addr();
        alice.send_to(&in_dialog(&caller_side, "ACK", 1, "b1", callers()), sut).await.unwrap();
        relay.relay(&scene, called(), true).await;
        assert!(first_line(&recv(bob.as_ref()).await).starts_with("ACK "));
        alice.send_to(&in_dialog(&caller_side, "BYE", 2, "b1", callers()), sut).await.unwrap();
        relay.relay(&scene, called(), true).await;
        let bye = recv(bob.as_ref()).await;
        assert!(first_line(&bye).starts_with("BYE "));
        bob.send_to(&response(&bye, 200, "b1"), sut).await.unwrap();
        relay.relay(&scene, callers(), false).await;
        let bye_ok = recv(alice.as_ref()).await;
        assert_eq!(header_value(&bye_ok, "CSeq").as_deref(), Some("2 BYE"));
    }
    assert_eq!(scene.orphans(), 0, "{:?}", scene.core.stats().samples());
    drop(calls);
    assert_eq!(scene.core.registry_size(), 0);
}

#[tokio::test(start_paused = true)]
async fn calls_at_once_through_a_system_that_keeps_the_call_id() {
    calls_at_once_through(Relay { keeps_call_id: true }).await;
}

#[tokio::test(start_paused = true)]
async fn calls_at_once_through_a_system_that_replaces_the_call_id() {
    calls_at_once_through(Relay { keeps_call_id: false }).await;
}
