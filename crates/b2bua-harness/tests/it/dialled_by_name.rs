//! Calls dialled to a peer by its name (ADR-0087), whom no address reaches: it is
//! connected from behind a NAT and listens nowhere, and its Contact is a name nobody
//! resolves. It is reached on the connection it holds, or told unreached at once.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::config::B2buaConfig;
use b2bua::decision::test_adapter::{reject, route_to};
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, NewCallOrigin, NewCallRequest, NewCallResponse,
    RouteDecision, SipDestination,
};
use b2bua_harness::{hangup, settle_until, B2buaSut};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Dialog, Harness, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_net::stream::ByteStreams;
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::common::connected_caller::{header, invite, target_and_to, Caller, Sent};

mod two_boxes;

const NODE: &str = "192.0.2.10:5060";
const ALICE: &str = "192.0.2.5:5060";
/// Where the phone system's connection comes from, and the name that proves.
const PBX: &str = "192.0.2.7:49152";
const PBX_NAME: &str = "box7";
/// A host no route may be dialled at: it is no address.
const NOWHERE: &str = "pbx.example.com";

/// Routes a call to the peers `plan` names in turn, one per failure, and keeps what it
/// was told of the caller.
struct Named {
    plan: Mutex<Vec<&'static str>>,
    told: Arc<Mutex<Vec<NewCallOrigin>>>,
}

impl Named {
    fn next(&self) -> Option<RouteDecision> {
        let mut plan = self.plan.lock().unwrap();
        let peer = (!plan.is_empty()).then(|| plan.remove(0))?;
        let host = if peer == "box2" { "192.0.2.2" } else { NOWHERE };
        let mut route = route_to(host, 5060);
        route.destination = route.destination.to_peer(peer);
        route.callback_context = Some("the plan".into());
        route.features.refer = Some(Default::default());
        Some(route)
    }
}

#[async_trait]
impl CallDecisionEngine for Named {
    async fn new_call(&self, _req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        Err(CallDecisionError::Unavailable("asked without the caller".into()))
    }

    async fn new_call_under(
        &self,
        origin: NewCallOrigin,
        _req: NewCallRequest,
    ) -> Result<NewCallResponse, CallDecisionError> {
        self.told.lock().unwrap().push(origin);
        Ok(NewCallResponse::Route(self.next().expect("a first route")))
    }

    async fn call_failure(
        &self,
        _req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        Ok(match self.next() {
            Some(route) => CallFailureResponse::Route(route),
            None => reject(503, "Service Unavailable"),
        })
    }

    async fn call_refer(
        &self,
        _req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        Ok(CallReferResponse::Allow {
            destination: SipDestination::new(NOWHERE, 5060).to_peer(PBX_NAME),
            new_refer_to: None,
            update_headers: None,
            no_answer_ms: None,
            callback_context: None,
            label: None,
        })
    }
}

struct Scene {
    h: Harness,
    net: SimulatedSignalingNetwork,
    sut: B2buaSut,
    alice: Agent,
    pbx: Caller,
    told: Arc<Mutex<Vec<NewCallOrigin>>>,
}

impl Scene {
    async fn new(
        name: &str,
        plan: &[&'static str],
        tune: impl FnOnce(&mut B2buaConfig) + Send + 'static,
    ) -> Self {
        let net = SimulatedSignalingNetwork::new(20);
        let h = Harness::over_connections_of_known_peers(name, net.clone());
        let told = Arc::default();
        let decision = Named { plan: Mutex::new(plan.to_vec()), told: Arc::clone(&told) };
        let alice = h.agent("alice", ALICE).await;
        let sut = B2buaSut::builder(Arc::new(decision)).tune(tune).start(&h, "b2bua", NODE).await;
        h.name_connection("pbx", PBX.parse().unwrap());
        let why = "what is for a peer goes to it alone, wherever its Contact says (ADR-0087)";
        h.waive(
            WaiverScope::rule("mid-dialog-wire-destination", why).on_party("b2bua").conditional(),
        );
        let (from, node) = (PBX.parse().unwrap(), NODE.parse().unwrap());
        let pbx = Caller(net.streams().connect(from, node).await.expect("connects"));
        Self { h, net, sut, alice, pbx, told }
    }

    async fn finish(self) {
        settle_until(|| self.sut.is_reaped()).await;
        self.sut.assert_fully_reaped();
        drop(self.pbx);
        let _ = self.h.finish().await;
    }
}

/// The final `status` of the phone system to `request`, its Contact no address.
fn answer(request: &str, status: &str) -> String {
    let (kind, body) = match request.starts_with("INVITE ") && status.starts_with('2') {
        true => {
            ("Contact: <sip:pbx@pbx.example.com>\r\nContent-Type: application/sdp\r\n", ANSWER_SDP)
        }
        false => ("", ""),
    };
    let to = header(request, "To");
    let to = if to.contains(";tag=") { to } else { format!("{to};tag=pbx") };
    format!(
        "SIP/2.0 {status}\r\nVia: {}\r\nFrom: {}\r\nTo: {to}\r\nCall-ID: {}\r\nCSeq: {}\r\n\
         {kind}Content-Length: {}\r\n\r\n{body}",
        header(request, "Via"),
        header(request, "From"),
        header(request, "Call-ID"),
        header(request, "CSeq"),
        body.len()
    )
}

/// The one request the phone system hears, a `method`, answered 200 but for an ACK.
async fn serves(pbx: &mut Caller, method: &str) -> String {
    let mut heard = pbx.heard().await;
    assert_eq!(heard.len(), 1, "one {method}: {heard:#?}");
    let request = heard.remove(0);
    assert!(request.starts_with(&format!("{method} ")), "{request}");
    if method != "ACK" {
        pbx.write(&answer(&request, "200 OK")).await;
    }
    request
}

/// Alice's call, which the phone system answers.
async fn answered(s: &mut Scene) -> (Dialog, String) {
    let node = NODE.parse().unwrap();
    let to_node = s.h.agent("node", "192.0.2.20:5060").await;
    let mut call = s.alice.invite(&to_node).with_sdp(OFFER_SDP).through(node).send().await;
    let invite = serves(&mut s.pbx, "INVITE").await;
    call.expect(200).await;
    let hers = call.ack().await;
    serves(&mut s.pbx, "ACK").await;
    (hers, invite)
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_listens_nowhere_is_dialled_by_its_name() {
    let mut s = Scene::new("dialled-by-name", &[PBX_NAME], |_| {}).await;
    let (mut hers, _) = answered(&mut s).await;
    let mut bye = hers.bye().await;
    serves(&mut s.pbx, "BYE").await;
    bye.expect(200).await;
    s.finish().await;
}

/// The first peer named holds no connection: nothing is waited for, and the peer the
/// failure's route names is as well reached by its name.
#[tokio::test(start_paused = true)]
async fn a_peer_that_is_not_connected_fails_its_attempt_at_once() {
    let mut s = Scene::new("dialled-by-name-next", &["box9", "BOX7"], |_| {}).await;
    let asked = tokio::time::Instant::now();
    let (mut hers, _) = answered(&mut s).await;
    assert!(asked.elapsed() < Duration::from_secs(1), "{:?}", asked.elapsed());
    let mut bye = hers.bye().await;
    serves(&mut s.pbx, "BYE").await;
    bye.expect(200).await;
    s.finish().await;
}

/// Neither a name of no peer's nor a peer that left lets the INVITE out.
#[tokio::test(start_paused = true)]
async fn a_name_that_leads_to_nobody_ends_the_call() {
    let s = Scene::new("dialled-by-name-nobody", &["no peer", "box9"], |_| {}).await;
    let to_node = s.h.agent("node", "192.0.2.20:5060").await;
    let node = NODE.parse().unwrap();
    let mut call = s.alice.invite(&to_node).with_sdp(OFFER_SDP).through(node).send().await;
    call.expect(503).await;
    s.finish().await;
}

/// The target of a transfer is one the decision names: it is dialled on the connection
/// it holds. It declines, and the call goes on.
#[tokio::test(start_paused = true)]
async fn a_transfer_goes_to_the_peer_its_decision_names() {
    let mut s = Scene::new("dialled-by-name-transfer", &["box2"], |_| {}).await;
    let bob = s.h.agent("bob", "192.0.2.2:5060").await;
    let node = NODE.parse().unwrap();
    let mut call = s.alice.invite(&bob).with_sdp(OFFER_SDP).through(node).send().await;
    let mut ringing = bob.receive("INVITE").await;
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut hers = call.ack().await;
    bob.receive("ACK").await;
    let mut his = ringing.dialog();
    let refer = his.send_request(InDialogMethod::Refer);
    let mut refer = refer.with_header("Refer-To", "<sip:pbx@pbx.example.com>").send().await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;
    let mut heard = s.pbx.heard().await;
    assert!(heard.len() == 1 && heard[0].starts_with("INVITE "), "{heard:#?}");
    s.pbx.write(&answer(&heard.remove(0), "603 Decline")).await;
    let mut told = bob.receive("NOTIFY").await;
    assert!(told.request().body().starts_with(b"SIP/2.0 603"), "{:?}", told.request());
    told.respond(200, "OK").await;
    serves(&mut s.pbx, "ACK").await;
    hangup(&mut hers, &bob).await;
    s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_decision_is_told_who_the_caller_is() {
    let mut s = Scene::new("dialled-by-name-caller", &[PBX_NAME], |_| {}).await;
    let (mut hers, _) = answered(&mut s).await;
    let told = s.told.lock().unwrap().remove(0);
    let caller = told.peer.expect("she is authenticated");
    assert_eq!(caller.name, "box5");
    assert_eq!(caller.from, told.source.expect("an address"));
    assert_eq!(caller.reached, NODE.parse::<SocketAddr>().unwrap());
    assert_eq!((caller.tls.as_str(), caller.certificate), ("1.3", None));
    let mut bye = hers.bye().await;
    serves(&mut s.pbx, "BYE").await;
    bye.expect(200).await;
    s.finish().await;
}

/// The Contact names the host its home states for it; the Via, the address.
#[tokio::test(start_paused = true)]
async fn a_leg_states_the_host_its_home_names_in_its_contact() {
    let mut s = Scene::new("dialled-by-name-contact", &[PBX_NAME], |config| {
        config.homes = vec![b2bua::config::Home {
            name: "tls".into(),
            ip: "192.0.2.10".parse().unwrap(),
            port: config.sip_local_port,
            transport: config.sip_transport,
            contact_host: Some("sbc1.example.com".parse().unwrap()),
            contact_port: None,
            realm: None,
        }];
    })
    .await;
    s.h.name_connection("ivy", "192.0.2.1:49152".parse().unwrap());
    let why = "she resolves no name: hers for the node is the address she is connected to";
    s.h.waive(WaiverScope::rule("mid-dialog-wire-destination", why).on_party("ivy"));
    let from = "192.0.2.1:49152".parse().unwrap();
    let ivy = s.net.streams().connect(from, NODE.parse().unwrap()).await;
    let mut ivy = Caller(ivy.expect("connects"));
    ivy.send(invite("up", "sip:pbx@192.0.2.10:5060", "1")).await;
    let dialled = serves(&mut s.pbx, "INVITE").await;
    assert!(header(&dialled, "Contact").contains("@sbc1.example.com:5060;"), "{dialled}");
    assert!(header(&dialled, "Via").contains(" 192.0.2.10:5060;"), "{dialled}");
    let ok = ivy.answered(200, "INVITE").await;
    let (target, to) = target_and_to(&ok);
    assert!(target.contains("@sbc1.example.com:5060;"), "{target}");
    let hers =
        |method, cseq, branch| Sent { method, target: &target, call: "up", to: &to, cseq, branch };
    ivy.send(hers("ACK", 1, "2")).await;
    serves(&mut s.pbx, "ACK").await;
    ivy.send(hers("BYE", 2, "3")).await;
    serves(&mut s.pbx, "BYE").await;
    ivy.answered(200, "BYE").await;
    drop(ivy);
    s.finish().await;
}
