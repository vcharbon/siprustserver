//! A node of one home over UDP and one over TCP at one IP address: each leg
//! uses its home's transport, a dialled leg the one its route states, and
//! states it in its Via and Contact (RFC 3261 §18.1.1, §19.1.1). A callee no
//! connection opens to fails its leg at once.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallTreatment, NewCallResponse, RouteDecision, ScriptedDecisionEngine, SipDestination,
};
use b2bua_harness::{hangup, settle_until, B2buaSut};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Dialog, Harness};
use sip_message::header::HeaderName;
use sip_message::Transport;
use sip_net_testkit::{Dial, SimulatedSignalingNetwork};

const HOME_UDP: &str = "192.0.2.10:5060";
const HOME_TCP: &str = "192.0.2.10:5070";
const ON_UDP: &str = "192.0.2.1:5060";
const ON_TCP: &str = "198.51.100.1:5060";
/// Longer than a connection takes to open or to be refused, shorter than any
/// timer of a transaction.
const SOON: Duration = Duration::from_millis(400);

/// The node, a party on each transport, and what each failure consult read.
struct Scene {
    h: Harness,
    net: SimulatedSignalingNetwork,
    on_udp: Agent,
    on_tcp: Agent,
    sut: B2buaSut,
    failures: Arc<Mutex<Vec<Option<String>>>>,
}

fn route(to: SipDestination) -> RouteDecision {
    let mut route = route_to(&to.host, to.port());
    route.destination = to;
    route.callback_context = Some("first".into());
    route
}

fn at(addr: &str, transport: Option<Transport>) -> SipDestination {
    let addr: std::net::SocketAddr = addr.parse().expect("an address");
    let to = SipDestination::new(addr.ip().to_string(), addr.port());
    match transport {
        Some(transport) => to.over(transport),
        None => to,
    }
}

impl Scene {
    /// Calls go to `first`, and to `then` when it fails, else the caller is
    /// answered.
    async fn new(name: &str, first: SipDestination, then: Option<SipDestination>) -> Self {
        let net = SimulatedSignalingNetwork::new(50);
        let h = Harness::over_connections_at(name, net.clone(), &[HOME_TCP, ON_TCP]);
        let on_udp = h.agent("alice", ON_UDP).await;
        let on_tcp = h.agent("bob", ON_TCP).await;
        let failures = Arc::<Mutex<Vec<_>>>::default();
        let seen = failures.clone();
        let decision = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(route(first.clone())))
            .on_failure(move |req| {
                seen.lock().unwrap().push(req.failure.timeout_kind.clone());
                match &then {
                    Some(to) => CallTreatment::Route(route(to.clone())),
                    None => CallTreatment::Relay { label: None },
                }
            })
            .build();
        let sut =
            B2buaSut::builder(Arc::new(decision)).first_home("udp").with_home("tcp", HOME_TCP);
        let sut = sut.start(&h, "b2bua", HOME_UDP).await;
        Self { h, net, on_udp, on_tcp, sut, failures }
    }

    /// `caller` calls through the home at `through` and `callee` answers, its
    /// INVITE stating `dialled`: the caller's dialog.
    async fn established(
        &self,
        (caller, through): (&Agent, &str),
        callee: &Agent,
        dialled: (Transport, &str),
    ) -> Dialog {
        let through = through.parse().expect("an address");
        let mut call = caller.invite(callee).with_sdp(OFFER_SDP).through(through).send().await;
        let mut invite = callee.receive("INVITE").await;
        let via = invite.request().top_via();
        let (host, port) = via.host_port();
        assert_eq!(
            (via.transport(), format!("{host}:{port}")),
            (dialled.0.in_via(), dialled.1.into())
        );
        assert_states(&contact(invite.request().raw_text(HeaderName::Contact)), dialled);
        invite.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        let ok = call.expect(200).await;
        let own = if through == HOME_UDP.parse().unwrap() {
            (Transport::Udp, HOME_UDP)
        } else {
            (Transport::Tcp, HOME_TCP)
        };
        assert_states(&contact(ok.raw_text(HeaderName::Contact)), own);
        let dialog = call.ack().await;
        callee.receive("ACK").await;
        dialog
    }

    async fn finish(self) {
        settle_until(|| self.sut.is_reaped()).await;
        self.sut.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

fn contact<T: ToString>(mut stated: impl Iterator<Item = T>) -> String {
    stated.next().expect("a Contact").to_string()
}

/// `contact` names `home` and its transport, none stated for UDP.
fn assert_states(contact: &str, (transport, home): (Transport, &str)) {
    assert!(contact.contains(&format!("@{home};")), "{contact}");
    let stated = transport.in_uri().map(|name| format!(";transport={name}"));
    match stated {
        Some(stated) => assert!(contact.contains(&stated), "{contact}"),
        None => assert!(!contact.contains("transport="), "{contact}"),
    }
}

#[tokio::test(start_paused = true)]
async fn a_udp_caller_reaches_a_tcp_callee_each_leg_stating_its_own_transport() {
    let s = Scene::new("leg-udp-to-tcp", at(ON_TCP, Some(Transport::Tcp)), None).await;
    let caller = (&s.on_udp, HOME_UDP);
    let mut dialog = s.established(caller, &s.on_tcp, (Transport::Tcp, HOME_TCP)).await;
    hangup(&mut dialog, &s.on_tcp).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_tcp_caller_reaches_a_udp_callee_whose_route_states_no_transport() {
    let s = Scene::new("leg-tcp-to-udp", at(ON_UDP, None), None).await;
    let caller = (&s.on_tcp, HOME_TCP);
    let mut dialog = s.established(caller, &s.on_udp, (Transport::Udp, HOME_UDP)).await;
    hangup(&mut dialog, &s.on_udp).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_route_over_a_transport_the_node_does_not_serve_draws_the_caller_a_503() {
    let s = Scene::new("leg-unserved-transport", at(ON_TCP, Some(Transport::Tls)), None).await;
    let through = HOME_UDP.parse().unwrap();
    let mut call = s.on_udp.invite(&s.on_tcp).with_sdp(OFFER_SDP).through(through).send().await;
    call.expect(503).await;
    s.finish().await;
}

/// The failure consult hears that the callee is unreachable and routes the call
/// over UDP, before any timer.
#[tokio::test(start_paused = true)]
async fn a_callee_no_connection_opens_to_is_rerouted_at_once() {
    let carol = "192.0.2.3:5060";
    let first = at(ON_TCP, Some(Transport::Tcp));
    let s = Scene::new("leg-unreachable-rerouted", first, Some(at(carol, None))).await;
    let carol = s.h.agent("carol", carol).await;
    s.net.streams().set_dial(ON_TCP.parse().unwrap(), Dial::Refused);
    let started = tokio::time::Instant::now();
    let caller = (&s.on_udp, HOME_UDP);
    let mut dialog = s.established(caller, &carol, (Transport::Udp, HOME_UDP)).await;
    assert!(started.elapsed() < SOON + SOON, "no timer ran: {:?}", started.elapsed());
    assert_eq!(*s.failures.lock().unwrap(), [Some("unreachable".to_string())]);
    hangup(&mut dialog, &carol).await;
    s.finish().await;
}

/// The route a failure consult answers states its own transport.
#[tokio::test(start_paused = true)]
async fn a_reroute_states_the_transport_of_the_leg_it_dials() {
    let carol = "192.0.2.3:5060";
    let then = Some(at(ON_TCP, Some(Transport::Tcp)));
    let s = Scene::new("leg-rerouted-to-tcp", at(carol, None), then).await;
    let carol = s.h.agent("carol", carol).await;
    let through = HOME_UDP.parse().unwrap();
    let mut call = s.on_udp.invite(&carol).with_sdp(OFFER_SDP).through(through).send().await;
    carol.receive("INVITE").await.respond(486, "Busy Here").await;
    carol.receive("ACK").await;
    let mut second = s.on_tcp.receive("INVITE").await;
    assert_eq!(second.request().top_via().transport(), "TCP");
    let stated = contact(second.request().raw_text(HeaderName::Contact));
    assert_states(&stated, (Transport::Tcp, HOME_TCP));
    second.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.on_tcp.receive("ACK").await;
    hangup(&mut dialog, &s.on_tcp).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_callee_no_connection_opens_to_draws_the_caller_a_503_at_once() {
    let s = Scene::new("leg-unreachable", at(ON_TCP, Some(Transport::Tcp)), None).await;
    s.net.streams().set_dial(ON_TCP.parse().unwrap(), Dial::Refused);
    let through = HOME_UDP.parse().unwrap();
    let started = tokio::time::Instant::now();
    let mut call = s.on_udp.invite(&s.on_tcp).with_sdp(OFFER_SDP).through(through).send().await;
    call.expect(503).await;
    assert!(started.elapsed() < SOON, "no timer ran: {:?}", started.elapsed());
    s.finish().await;
}

/// The callee's connection is lost with the call up, which changes nothing;
/// the caller's BYE finds none to open, and the call ends with it, before
/// Timer F.
#[tokio::test(start_paused = true)]
async fn a_bye_no_connection_opens_for_ends_the_call_at_once() {
    let s = Scene::new("bye-unreachable", at(ON_TCP, Some(Transport::Tcp)), None).await;
    let caller = (&s.on_udp, HOME_UDP);
    let mut dialog = s.established(caller, &s.on_tcp, (Transport::Tcp, HOME_TCP)).await;
    let (home, peer) = (HOME_TCP.parse().unwrap(), ON_TCP.parse().unwrap());
    s.net.streams().reset(home, peer);
    s.net.streams().set_dial(peer, Dial::Refused);
    s.h.advance(SOON).await;
    assert!(!s.sut.is_reaped(), "a lost connection ends no call");
    let mut bye = dialog.bye().await;
    bye.expect(200).await;
    s.h.advance(SOON).await;
    assert!(s.sut.is_reaped(), "no timer is waited for");
    s.finish().await;
}
