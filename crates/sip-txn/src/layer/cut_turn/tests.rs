//! A transaction in each state a turn cut short may leave it in, set by hand, and
//! what its consumer or its peer hears.

use std::sync::Arc;

use bytes::Bytes;
use call::TxnTimeoutKind;
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::CustomParser;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::mpsc;

use super::*;
use crate::layer::config::TransactionConfig;
use crate::layer::event_age::EventAges;
use crate::layer::home::{Home, HomeId};
use crate::layer::key::ServerTxnKey;
use crate::layer::refusals::InviteRefusals;
use crate::layer::reliable::Reliable;
use crate::layer::stream_gate::Queued;
use crate::layer::turn::Done;
use crate::layer::txn::{NewTransaction, TxnId, TxnState};
use crate::metrics::MetricsInner;
use crate::rng::IdGen;

const BRANCH: &str = "z9hG4bK-1";

const INVITE: &str = "INVITE sip:uas@192.0.2.1 SIP/2.0\r\n\
    Via: SIP/2.0/UDP 192.0.2.9:5060;branch=z9hG4bK-in\r\n\
    Max-Forwards: 70\r\n\
    From: <sip:uac@192.0.2.9>;tag=uac\r\n\
    To: <sip:uas@192.0.2.1>\r\n\
    Call-ID: in@unit\r\n\
    CSeq: 1 INVITE\r\n\
    Contact: <sip:uac@192.0.2.9>\r\n\
    Content-Length: 0\r\n\r\n";

fn server(key: ServerTxnKey, req: SipRequest) -> NewTransaction {
    NewTransaction {
        id: TxnId::Server(key),
        kind: TxnKind::Invite,
        method: Method::Invite,
        cseq: 1,
        call_id: "in@unit".to_string(),
        from_tag: "uac".to_string(),
        original_request: Some(req),
        call_ref: None,
        leg_id: None,
        incarnation_mark: None,
        state: TxnState::Trying,
        destination: None,
        home: HomeId::default(),
    }
}

struct Rig {
    owner: Owner,
    events: mpsc::Receiver<Queued>,
}

impl Rig {
    fn new() -> Self {
        let (events_tx, events) = mpsc::channel(16);
        let refusals = InviteRefusals::new(Arc::new(|req| {
            generate_response(req, 503, "Service Unavailable", &GenerateResponseOpts::default())
        }));
        let config = TransactionConfig {
            invite_refusals: Some(refusals),
            ..TransactionConfig::new(Arc::new(IdGen::seeded(1)))
        };
        let owner = Owner::new(
            Arc::new(CustomParser::new()),
            (events_tx, Arc::new(EventAges::new(16))),
            (None, None),
            Arc::new(MetricsInner::new()),
            Reliable::datagrams(),
            config,
        );
        Self { owner, events }
    }

    /// An owner with one BYE, just opened: nothing would end it but its lifetime.
    fn opened() -> Self {
        let mut rig = Self::new();
        let head = NewTransaction {
            id: TxnId::Client(BRANCH.to_string()),
            kind: TxnKind::NonInvite,
            method: Method::Bye,
            cseq: 1,
            call_id: "one@unit".to_string(),
            from_tag: "from".to_string(),
            original_request: None,
            call_ref: Some("call-1".to_string()),
            leg_id: None,
            incarnation_mark: None,
            state: TxnState::Trying,
            destination: None,
            home: HomeId::default(),
        };
        rig.owner.open_txn_with(head, |_| {});
        rig
    }

    /// An owner holding the server transaction of [`INVITE`], its turn cut short
    /// having `opened` it or not, settled over a peer: whether it stays, and
    /// what the peer hears.
    async fn invited(opened: bool) -> (bool, usize) {
        let mut rig = Self::new();
        let net = SimulatedSignalingNetwork::new(1);
        let bind = |at: &str| BindUdpOpts::new(at.parse().expect("an address"), 16);
        let endpoint = net.bind_udp(bind("192.0.2.1:5060")).await.expect("binds");
        let peer = net.bind_udp(bind("192.0.2.9:5060")).await.expect("binds");
        let home = Home { endpoint, advertised: None, peers_over: None, realm: None };
        let raw = Bytes::from_static(INVITE.as_bytes());
        let Some(SipMessage::Request(req)) = rig.owner.read(&raw) else { panic!("an INVITE") };
        let key = ServerTxnKey::of(&req).expect("a branch");
        rig.owner.open_txn_with(server(key.clone(), req), |_| {});
        rig.owner.done = Done { opened, ..Done::default() };
        let arrival = (peer.local_addr(), HomeId::default());
        rig.owner.clear(&Homes::one(home), Took::Packet(raw, arrival)).await;
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let heard = std::iter::from_fn(|| peer.try_recv());
        let refused = heard.filter(|p| p.raw.starts_with(b"SIP/2.0 503")).count();
        (rig.owner.server(key.id()).is_some(), refused)
    }

    /// The same, waiting for its answer.
    fn waiting() -> Self {
        let mut rig = Self::opened();
        let to = std::net::SocketAddr::from(([192, 0, 2, 1], 5060));
        let kind = TxnTimeoutKind::Response;
        rig.owner.start_client_retransmit(BRANCH, Bytes::new(), to, 32_000, kind);
        rig
    }

    /// How many `Timeout`s settling it tells, and whether it stays.
    fn settled(mut self) -> (usize, bool) {
        self.owner.settle_client(BRANCH);
        let told = std::iter::from_fn(|| self.events.try_recv().ok())
            .filter(|queued| matches!(queued.event, TransactionEvent::Timeout { .. }))
            .count();
        (told, self.owner.clients.get(BRANCH).is_some())
    }
}

#[tokio::test(start_paused = true)]
async fn one_that_nothing_would_end_ends_and_is_told() {
    assert_eq!(Rig::opened().settled(), (1, false));
}

#[tokio::test(start_paused = true)]
async fn one_still_waiting_stays() {
    assert_eq!(Rig::waiting().settled(), (0, true));
}

#[tokio::test(start_paused = true)]
async fn one_whose_final_nobody_was_told_ends_and_is_told() {
    let mut rig = Rig::waiting();
    let finished = |owner: &mut Owner, handed_up| {
        owner.done = Done { finished: true, handed_up, ..Done::default() };
        if let Some(txn) = owner.clients.get_mut(BRANCH) {
            txn.state = TxnState::Completed;
        }
    };
    finished(&mut rig.owner, false);
    assert_eq!(rig.settled(), (1, false));
    let mut told = Rig::waiting();
    finished(&mut told.owner, true);
    assert_eq!(told.settled(), (0, true), "its consumer has its final");
}

#[tokio::test(start_paused = true)]
async fn the_invite_a_turn_opened_and_handed_to_nobody_is_forsaken_and_refused() {
    assert_eq!(Rig::invited(true).await, (false, 1));
}

#[tokio::test(start_paused = true)]
async fn one_that_was_there_before_the_turn_stays() {
    assert_eq!(Rig::invited(false).await, (true, 0));
}

/// A final set with no hold: Timer H, 64·T1, then ends it (RFC 3261 §17.2.1).
#[tokio::test(start_paused = true)]
async fn a_server_transaction_answered_with_no_hold_takes_it() {
    let mut rig = Rig::new();
    let raw = Bytes::from_static(INVITE.as_bytes());
    let Some(SipMessage::Request(req)) = rig.owner.read(&raw) else { panic!("an INVITE") };
    let key = ServerTxnKey::of(&req).expect("a branch");
    rig.owner.open_txn_with(server(key.clone(), req), |txn| {
        txn.state = TxnState::Completed;
        txn.last_response_status = Some(486);
    });
    rig.owner.settle_answered(key.id());
    let lifetime = rig.owner.server(key.id()).map(|txn| txn.lifetime);
    assert!(matches!(lifetime, Some(Lifetime::Held { .. })), "{lifetime:?}");
}
