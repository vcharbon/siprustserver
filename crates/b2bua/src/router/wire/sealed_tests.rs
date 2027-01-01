//! What a message of a call leaves as on a worker whose relay secures media,
//! by each way out: the keys of this worker's own in their handles' place, on
//! the side they were granted for, and no other message that states a key.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use b2bua_core::anchor::AnchorSideId;
use call::{AnsweredRequest, CallModelState, Repeated, RetainedEmission};
use sip_clock::Clock;
use sip_message::sdp_sealed::{CryptoLine, KeyHandle, RefusedKey};
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use srtp::{sdes, MasterKey, Suite};

use super::*;
use crate::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, MediaRelay, NoticeAddress, Open,
    Probe, Unreachable,
};
use crate::config::B2buaConfig;
use crate::effects::{OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance};
use crate::node::test_deps::test_deps;
use crate::router::commit::emit;
use crate::router::test_relay::{Relay, PAIR};
use crate::router::test_support::{answered, src, NODE_SIP_ADDR};
use crate::B2buaCore;

const SUITE: Suite = Suite::AeadAes256Gcm;
const BRANCH: &str = "z9hG4bK-answered";

/// The test relay, securing media.
#[derive(Default)]
struct Securing(Relay);

#[async_trait::async_trait]
impl AnchorPort for Securing {
    fn pair(&self) -> &str {
        self.0.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.0.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.0.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.0.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.0.probe().await
    }

    fn secures_media(&self) -> bool {
        true
    }
}

/// A test key of [`SUITE`], every octet `octet`.
fn key(octet: u8) -> MasterKey {
    MasterKey::new(SUITE, &[octet; 32], &[octet; 12]).unwrap()
}

/// The `a=crypto` line of `key` as it is on the wire.
fn stated(key: &MasterKey) -> String {
    format!("a=crypto:1 {} {}", SUITE.name(), sdes::write(key).as_str())
}

/// The sealed line of `handle`.
fn sealed(handle: KeyHandle) -> String {
    CryptoLine { tag: "1".into(), suite: SUITE.name().into(), key: Ok(handle) }.to_string()
}

/// A worker whose relay secures media, one answered call of alice's on it,
/// and alice.
struct Rig {
    core: B2buaCore,
    call: Call,
    alice: Box<dyn UdpEndpoint>,
}

impl Rig {
    async fn new() -> Self {
        let net = SimulatedSignalingNetwork::new(1);
        let alice = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
        let at = SocketAddr::from(NODE_SIP_ADDR);
        let endpoint = net.bind_udp(BindUdpOpts::new(at, 256)).await.unwrap();
        let config = B2buaConfig {
            self_ordinal: "w0".into(),
            sip_local_ip: at.ip().to_string(),
            sip_local_port: at.port(),
            ..Default::default()
        };
        let relay = MediaRelay::new(Arc::new(Securing::default()), NoticeAddress::new("w0"));
        let deps = test_deps(config, Clock::test_at(0), 1);
        let core = B2buaCore::spawn_anchored(endpoint, deps, Vec::new(), None, Some(relay));
        let mut call = answered("w0", "w1", "sealed@10.0.0.9");
        b2bua_core::anchor::owe_session(&mut call, PAIR);
        Self { core: core.unwrap(), call, alice }
    }

    fn keys(&self) -> Arc<Keys> {
        let keys = self.core.router_ctx().txn.keys.clone();
        keys.expect("the worker seals keys")
    }

    /// The relay's grant of `key` for `side` of the call's session.
    fn granted(&self, side: AnchorSideId, key: MasterKey) -> KeyHandle {
        self.keys().grant(session_name(&self.call), side, &Arc::new(key))
    }

    /// The 200 to alice's UPDATE on [`BRANCH`], its description stating
    /// `line`.
    fn ok(&self, line: &str) -> Vec<u8> {
        let body = format!("v=0\r\nm=audio 30000 RTP/SAVP 0\r\n{line}\r\n");
        format!(
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP {};branch={BRANCH}\r\n\
             From: <sip:alice@example.com>;tag=alicetag\r\n\
             To: <sip:bob@example.com>;tag=b2b-tag\r\nCall-ID: {}\r\nCSeq: 2 UPDATE\r\n\
             Contact: <sip:b2bua@127.0.0.2:5080>\r\nContent-Type: application/sdp\r\n\
             Content-Length: {}\r\n\r\n{body}",
            src(),
            self.call.a_leg.call_id,
            body.len()
        )
        .into_bytes()
    }

    /// [`ok`](Self::ok) without its description.
    fn bare(&self) -> String {
        let ok = String::from_utf8(self.ok("")).unwrap();
        let (head, _) = ok.split_once("\r\n\r\n").unwrap();
        let kept = head.lines().filter(|line| !line.starts_with("Content-"));
        let kept: String = kept.map(|line| format!("{line}\r\n")).collect();
        format!("{kept}Content-Length: 0\r\n\r\n")
    }

    /// An INFO to alice in her dialog, its body stating `line`.
    fn info(&self, line: &str) -> Vec<u8> {
        format!(
            "INFO sip:alice@10.0.0.9:5060 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.2:5080;branch=z9hG4bK-info\r\nMax-Forwards: 70\r\n\
             From: <sip:bob@example.com>;tag=b2b-tag\r\n\
             To: <sip:alice@example.com>;tag=alicetag\r\nCall-ID: {}\r\nCSeq: 2 INFO\r\n\
             Contact: <sip:b2bua@127.0.0.2:5080>\r\nContent-Type: text/plain\r\n\
             Content-Length: {}\r\n\r\n{line}\r\n",
            self.call.a_leg.call_id,
            line.len() + 2
        )
        .into_bytes()
    }

    /// Put `body` on the wire toward alice, a message of the call's.
    async fn emit(&self, body: OutboundBody, mode: OutboundTxnMode) {
        let eff = OutboundSipEffect {
            body,
            mode,
            destination: (src().ip().to_string(), src().port()),
            label: "sealed".into(),
            leg_id: Some(self.call.a_leg.leg_id.clone()),
            provenance: Provenance::Authored,
            from_leg: None,
        };
        emit(self.core.router_ctx(), &self.call.call_ref, &self.call, &eff, 0).await;
    }

    /// What alice hears next, within a second.
    async fn heard(&self) -> Option<Vec<u8>> {
        let heard = tokio::time::timeout(Duration::from_secs(1), self.alice.recv()).await;
        Some(heard.ok().flatten()?.raw.to_vec())
    }

    fn stopped(&self) -> u64 {
        self.core.relay_counts().expect("a relay").keys_stopped
    }
}

fn typed(image: &[u8]) -> OutboundBody {
    match read_stored(image).unwrap() {
        SipMessage::Request(request) => OutboundBody::Request(request),
        SipMessage::Response(response) => OutboundBody::Response(response),
    }
}

fn retained(image: &[u8]) -> RetainedEmission {
    let to = (src().ip().to_string(), src().port());
    RetainedEmission::on_trigger(image.to_vec(), to, Repeated::response("UPDATE", 200))
}

/// A final keeps its sealed form in the record; the first copy of it to
/// leave, the retained one and the one a late copy of its request draws, once
/// its transaction ended, are the same bytes, the key in them.
#[tokio::test(start_paused = true)]
async fn a_stored_final_is_repeated_with_its_key() {
    let mut rig = Rig::new().await;
    let ours = rig.granted(AnchorSideId::Caller, key(7));
    let kept = rig.ok(&sealed(ours));
    let want = rig.ok(&stated(&key(7)));
    let final_ = retained(&kept);
    rig.call.answered.push(AnsweredRequest::new("UPDATE", BRANCH, Some(final_.clone()), 0));
    rig.core.router_ctx().state.create(rig.call.clone(), None);

    rig.emit(typed(&kept), OutboundTxnMode::ServerResponse).await;
    assert_eq!(rig.heard().await.as_deref(), Some(&*want), "as it first left");
    rig.emit(OutboundBody::Datagram(final_), OutboundTxnMode::Raw).await;
    assert_eq!(rig.heard().await.as_deref(), Some(&*want), "repeated by the call");
    let update = format!(
        "UPDATE sip:b2bua@127.0.0.2:5080 SIP/2.0\r\nVia: SIP/2.0/UDP {};branch={BRANCH}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:alice@example.com>;tag=alicetag\r\n\
         To: <sip:bob@example.com>;tag=b2b-tag\r\nCall-ID: {}\r\nCSeq: 2 UPDATE\r\n\
         Contact: <sip:alice@10.0.0.9:5060>\r\nContent-Length: 0\r\n\r\n",
        src(),
        rig.call.a_leg.call_id
    );
    rig.alice.send_to(update.as_bytes(), NODE_SIP_ADDR.into()).await.unwrap();
    assert_eq!(rig.heard().await.as_deref(), Some(&*want), "drawn by a copy of its request");
    assert_eq!(rig.stopped(), 0);
}

/// By every way out, a message toward alice that states her own key, one
/// granted for the other side, one of ours under another suite, a refused
/// one, or one that is not sealed is not sent, and the call ends; a final
/// leaves without its description first.
#[tokio::test(start_paused = true)]
async fn a_key_that_is_not_of_the_side_it_leaves_on_never_leaves() {
    type Line = fn(&Rig) -> String;
    let rows: [(&str, Line); 5] = [
        ("her own", |rig| sealed(rig.keys().handle(&key(1)))),
        ("the other side's", |rig| sealed(rig.granted(AnchorSideId::Callee, key(2)))),
        ("another suite", |rig| {
            let ours = sealed(rig.granted(AnchorSideId::Caller, key(3)));
            ours.replace(SUITE.name(), Suite::AeadAes128Gcm.name())
        }),
        ("refused", |_| {
            let key = Err(RefusedKey::Suite);
            CryptoLine { tag: "1".into(), suite: SUITE.name().into(), key }.to_string()
        }),
        ("not sealed", |_| stated(&key(4))),
    ];
    for (row, line) in rows {
        for way in ["response", "datagram", "request", "raw request"] {
            let rig = Rig::new().await;
            rig.core.router_ctx().state.create(rig.call.clone(), None);
            let line = line(&rig);
            let (body, mode) = match way {
                "response" => (typed(&rig.ok(&line)), OutboundTxnMode::ServerResponse),
                "datagram" => {
                    (OutboundBody::Datagram(retained(&rig.ok(&line))), OutboundTxnMode::Raw)
                }
                "request" => {
                    (typed(&rig.info(&line)), OutboundTxnMode::NewClient(TxnKind::NonInvite))
                }
                _ => (typed(&rig.info(&line)), OutboundTxnMode::Raw),
            };
            rig.emit(body, mode).await;
            if matches!(way, "response" | "datagram") {
                let bare = rig.heard().await.map(|raw| String::from_utf8(raw).unwrap());
                let bare = bare.unwrap_or_else(|| panic!("{row}, {way}: no final"));
                assert_eq!(bare, rig.bare(), "{row}, {way}");
            }
            let next = rig.heard().await.map(|raw| String::from_utf8(raw).unwrap());
            let next = next.unwrap_or_else(|| panic!("{row}, {way}: the call goes on"));
            assert!(next.starts_with("BYE "), "{row}, {way}: {next}");
            assert_eq!(rig.stopped(), 1, "{row}, {way}");
            let state = rig.core.router_ctx().state.model_state(&rig.call.call_ref);
            assert_ne!(state, Some(CallModelState::Active), "{row}, {way}");
        }
    }
}

/// A seed that would repeat a key that may not leave is handed over without
/// it where it is a final; on no leg of the call any key is stopped, ours or
/// not, a request leaving nothing in its place.
#[tokio::test(start_paused = true)]
async fn a_seed_and_a_message_on_no_leg_are_held_to_the_same() {
    let rig = Rig::new().await;
    let hers = sealed(rig.keys().handle(&key(1)));
    let ours = sealed(rig.granted(AnchorSideId::Caller, key(2)));
    let SipMessage::Response(response) = read_stored(&rig.ok(&hers)).unwrap() else {
        panic!("a response")
    };
    let seed =
        TxnSeed::ServerNonInviteAnswered { response, dest: src(), leg_id: None, bound_ms: 1_000 };
    let ctx = rig.core.router_ctx();
    let seeded = crate::router::placed_seeds::seed(ctx, &rig.call, vec![seed]).await;
    assert_eq!((seeded, rig.stopped()), (Some(1), 1));
    let sent = ctx.txn.send_raw_on("c@h", rig.ok(&ours), src(), HomeId::FIRST).await;
    assert_eq!((sent, rig.stopped()), (Ok(()), 2));
    for from in ["the seed", "the datagram"] {
        let bare = rig.heard().await.map(|raw| String::from_utf8(raw).unwrap());
        assert_eq!(bare, Some(rig.bare()), "{from}");
    }
    let sent = ctx.txn.send_raw_on("c@h", rig.info(&ours), src(), HomeId::FIRST).await;
    assert_eq!((sent, rig.stopped()), (Err(HomeSendError::Closed), 3));
    assert_eq!(rig.heard().await, None);
}
