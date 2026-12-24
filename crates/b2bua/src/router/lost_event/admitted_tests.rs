//! A new INVITE whose intake panics between its admission and its queueing
//! (ADR-0051 §5): its caller is refused, and neither the count of the calls not
//! born yet nor the CPS bucket keeps anything of it.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::decision::test_adapter::reject;
use crate::decision::ScriptedDecisionEngine;
use crate::router::test_support::{invite, node_probed, src, NODE_SIP_ADDR};
use crate::turn_probe::{Hold, SharedStep, TurnMark, TurnProbe, TurnProbes};

/// Panics on the first INVITE admitted.
struct PanicsOnceAdmitted {
    armed: AtomicBool,
}

impl TurnProbe for PanicsOnceAdmitted {
    fn reached(&self, _mark: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn shared_step(&self, _node: &str, step: SharedStep<'_>) {
        let picked =
            matches!(step, SharedStep::Admitted(_)) && self.armed.swap(false, Ordering::SeqCst);
        assert!(!picked, "probe: panic behind the admission");
    }
}

/// The status of the final to the INVITE of `cid` alone: an earlier call's,
/// not acknowledged, is sent again meanwhile.
async fn final_to(caller: &dyn UdpEndpoint, cid: &str) -> u16 {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
    while let Ok(Some(packet)) = tokio::time::timeout_at(deadline, caller.recv()).await {
        let text = String::from_utf8_lossy(&packet.raw).to_string();
        let status = text.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or_default();
        if text.contains(&format!("Call-ID: {cid}@")) && status >= 200 {
            return status;
        }
    }
    0
}

/// Of three calls on a bucket of one token never filled again, the first's
/// INVITE panics once admitted: the second is served on the token it left, and
/// the third finds none.
#[tokio::test(start_paused = true)]
async fn an_admitted_invite_whose_intake_panics_leaves_its_token() {
    let net = SimulatedSignalingNetwork::new(1);
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let busy = ScriptedDecisionEngine::builder()
        .fallback(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            reject(486, "Busy Here")
        })
        .build();
    let one_token = |c: &mut crate::config::B2buaConfig| {
        c.cps_bucket_size = 1;
        c.cps_bucket_rate = 0;
        c.overload_panic_elu_threshold = 1.1;
    };
    let probes = TurnProbes::new(Arc::new(PanicsOnceAdmitted { armed: AtomicBool::new(true) }));
    let n = node_probed(&net, "w0", Arc::new(busy), one_token, Vec::new(), probes).await;
    let caller = net.bind_udp(BindUdpOpts::new(src(), 64)).await.unwrap();
    let unborn = || n.core.router_ctx().unborn.count();
    let mut finals = Vec::new();
    for cid in ["first", "second", "third"] {
        let to = SocketAddr::from(NODE_SIP_ADDR);
        caller.send_to(invite("w0", "w1", cid).image(), to).await.unwrap();
        finals.push(final_to(caller.as_ref(), cid).await);
        assert_eq!(unborn(), 0, "{cid}: no call is counted unborn");
    }
    assert_eq!(finals, [503, 486, 503]);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the second alone is decided");
    assert_eq!(n.metrics.handler_panics_total(), 1);
}
