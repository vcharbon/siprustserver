//! A relay that applies each request after a wait of its own, and whose
//! replies come late or never: whatever the order, a call refused leaves it
//! no session. The waits are drawn from fixed seeds, one a call.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::anchor::RelayBounds;
use media_relay_rtpengine::{RtpenginePort, Settings};
use rtpengine_ng::testkit::Relay;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::time::{sleep, sleep_until, Instant};

use crate::late_openings::{anchored, offer};
use crate::relay::{at, Received, BIND, CONTROL, MEDIA};

/// The calls at once of each pair of sides.
const CALLS: usize = 240;
/// When an opening's replies leave at the earliest, its first command's apart,
/// from that command: past its bound, so that its call is refused.
const REFUSED_BY: Duration = Duration::from_millis(900);
/// Within an opening's bound, in milliseconds.
const IN_TIME: u64 = 120;
/// Longer than every retry of every command.
const SETTLED: Duration = Duration::from_secs(90);

/// How far the relay strays in each call, one after the other: the longest a
/// request waits to be applied, in milliseconds, a reply half of it at most;
/// and the replies lost, of a hundred.
const DISORDERS: [(u64, u64); 3] = [(400, 0), (1_500, 30), (4_000, 60)];

/// One call at the relay.
struct Call {
    /// The state of its draws (xorshift).
    draws: u64,
    wait_ms: u64,
    lost: u64,
    /// Its opening's first command is answered in time, so that the opening
    /// takes its second step.
    is_begun: bool,
    /// The cookie of that command, and when it came.
    first: (String, Instant),
}

/// What becomes of one request.
struct Fate {
    applied_after: Duration,
    answered_after: Duration,
    answered_from: Instant,
    is_lost: bool,
}

impl Call {
    /// The `n`th call, whose first request is `request`.
    fn nth(n: usize, request: &Received) -> Self {
        let (wait_ms, lost) = DISORDERS[n / 2 % DISORDERS.len()];
        let seed = u64::try_from(n).expect("a few calls") + 1;
        let draws = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let first = (request.cookie(), Instant::now());
        Self { draws, wait_ms, lost, is_begun: n.is_multiple_of(2), first }
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.draws ^= self.draws << 13;
        self.draws ^= self.draws >> 7;
        self.draws ^= self.draws << 17;
        self.draws % bound
    }

    fn fate(&mut self, request: &Received) -> Fate {
        let (applied, answered) = (self.below(self.wait_ms + 1), self.below(self.wait_ms / 2 + 1));
        let is_lost = self.below(100) < self.lost;
        let (first, came) = &self.first;
        let is_first = *first == request.cookie();
        let is_in_time = is_first && self.is_begun;
        let is_held = !is_first && request.command() != "delete";
        let applied = if is_in_time { applied % IN_TIME } else { applied };
        Fate {
            applied_after: Duration::from_millis(applied),
            answered_after: Duration::from_millis(if is_in_time { 0 } else { answered }),
            answered_from: if is_held { *came + REFUSED_BY } else { *came },
            is_lost: is_lost && !is_in_time,
        }
    }
}

/// `relay` served at `endpoint`, every request to its own fate.
async fn serve(endpoint: Arc<dyn UdpEndpoint>, relay: Arc<Mutex<Relay>>) {
    let started = Instant::now();
    let mut calls = BTreeMap::new();
    while let Some(packet) = endpoint.recv().await {
        let request = Received { src: packet.src, raw: packet.raw.to_vec() };
        let (n, session) = (calls.len(), request.text("call-id").expect("a session"));
        let call = calls.entry(session).or_insert_with(|| Call::nth(n, &request));
        let fate = call.fate(&request);
        let (relay, endpoint) = (relay.clone(), endpoint.clone());
        tokio::spawn(async move {
            sleep(fate.applied_after).await;
            let reply = relay.lock().unwrap().answer(started.elapsed(), &request.raw);
            sleep(fate.answered_after).await;
            sleep_until(fate.answered_from).await;
            if !fate.is_lost {
                endpoint.send_to(&reply.expect("a request"), request.src).await.unwrap();
            }
        });
    }
}

/// [`CALLS`] calls, their sides secured where `secured` says so: none is left
/// a session.
async fn leaves_no_session(name: &str, secured: [bool; 2]) {
    let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
    let endpoint = net.bind_udp(BindUdpOpts::new(at(CONTROL), 1_024)).await.unwrap();
    let settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    let (port, _reader) = RtpenginePort::start(settings, &*net, 1).await.unwrap();
    let relay = Arc::new(Mutex::new(Relay::default()));
    let serving = tokio::spawn(serve(Arc::from(endpoint), relay.clone()));
    let bounds =
        RelayBounds { breaker_misses: u32::MAX, in_flight: CALLS, ..RelayBounds::default() };
    let scene = anchored(name, port, bounds, secured).await;
    let mut calls = Vec::new();
    for _ in 0..CALLS {
        let invite = scene.alice.invite(&scene.bob).with_sdp(&offer(secured[0]));
        calls.push(invite.through(scene.b2bua.addr).send().await);
    }
    for call in &mut calls {
        call.expect(503).await;
    }
    sleep(SETTLED).await;
    serving.abort();
    let counts = scene.b2bua.relay_counts().unwrap();
    assert_eq!(counts.refused_unanswered, CALLS as u64, "every opening missed: {counts:?}");
    let backlog = scene.b2bua.relay_backlog().unwrap();
    assert_eq!((backlog.waiting, backlog.in_flight, backlog.late_opens), (0, 0, 0));
    scene.finish().await;
    assert_eq!(relay.lock().unwrap().held(), Vec::<String>::new());
}

#[tokio::test(start_paused = true)]
async fn a_secured_callers_calls_refused_leave_no_session_in_any_order() {
    leaves_no_session("misordered-caller", [true, false]).await;
}

#[tokio::test(start_paused = true)]
async fn a_secured_callees_calls_refused_leave_no_session_in_any_order() {
    leaves_no_session("misordered-callee", [false, true]).await;
}

#[tokio::test(start_paused = true)]
async fn calls_secured_on_both_sides_refused_leave_no_session_in_any_order() {
    leaves_no_session("misordered-both", [true, true]).await;
}

#[tokio::test(start_paused = true)]
async fn plain_calls_refused_leave_no_session_in_any_order() {
    leaves_no_session("misordered-plain", [false, false]).await;
}
