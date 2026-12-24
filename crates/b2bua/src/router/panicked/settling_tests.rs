//! A settling that panics too leaves the limiter release a panicked turn may
//! owe: the turn that ends the call still releases its key.

use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua_core::config_generation::{pin, ConfigGenerationId};
use b2bua_sdk::event::CallEvent;
use b2bua_sdk::rewrite::Rewrite;
use futures_util::FutureExt;
use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use super::{settle_and_resume, Failed};
use crate::cdr::InMemoryCdrWriter;
use crate::config::{B2buaConfig, GenerationValues};
use crate::dispatch::HandlerFailure;
use crate::generation_source::ConfigGenerationSource;
use crate::limiter::{
    AdmitOutcome, CallLimiter, LimiterEntry, LimiterHeld, LimiterReports, RefreshAnswer,
    RefreshCall, ReleaseAnswer,
};
use crate::node::test_deps::test_deps;
use crate::router::test_support::{answered, caller_bye, NODE_SIP_ADDR};
use crate::B2buaCore;

/// Panics the first time it is asked a generation's values.
#[derive(Default)]
struct FirstReadPanics(AtomicBool);

impl ConfigGenerationSource for FirstReadPanics {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(1)
    }

    fn values(&self, _: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        assert!(self.0.swap(true, Ordering::SeqCst), "probe: panic as the safepoint lands");
        Some(Arc::new(GenerationValues::default()))
    }
}

/// Grants nothing and keeps the keys released on it.
#[derive(Default)]
struct Released(Mutex<Vec<String>>);

#[async_trait]
impl CallLimiter for Released {
    fn admit_budget(&self) -> Duration {
        crate::limiter::LOCAL_ADMIT_BUDGET
    }
    async fn admit(
        &self,
        _: &str,
        _: u64,
        _: &LimiterHeld,
        _: &[LimiterEntry],
        _: bool,
    ) -> AdmitOutcome {
        AdmitOutcome::NotSent
    }
    async fn release(&self, keys: &[String]) -> ReleaseAnswer {
        self.0.lock().unwrap().extend_from_slice(keys);
        ReleaseAnswer::Released
    }
    async fn refresh(&self, _: &[RefreshCall]) -> RefreshAnswer {
        RefreshAnswer::Unavailable
    }
    fn report_to(&self, _: LimiterReports) {}
}

/// The settling of the panicked turn on alice's BYE panics as it lands its
/// record; the verdict ends the call, and its limiter key is released.
#[tokio::test(start_paused = true)]
async fn a_settling_that_panics_leaves_the_limiter_release_owed() {
    let net = SimulatedSignalingNetwork::new(1);
    let addr = SocketAddr::from(NODE_SIP_ADDR);
    let endpoint = net.bind_udp(BindUdpOpts::new(addr, 64)).await.expect("the node's address");
    let config = B2buaConfig {
        self_ordinal: "w0".into(),
        sip_local_ip: addr.ip().to_string(),
        sip_local_port: addr.port(),
        outbound_rewrite: Some(|_| Rewrite::default()),
        ..Default::default()
    };
    let cdr = InMemoryCdrWriter::new();
    let mut deps = test_deps(config, Clock::test_at(0), 1);
    deps.generations = Some(Arc::new(FirstReadPanics::default()));
    deps.cdr = Arc::new(cdr.clone());
    let limiter = Arc::new(Released::default());
    deps.limiter = limiter.clone();
    let core = B2buaCore::spawn(endpoint, deps).expect("one home");
    let ctx = core.router_ctx().clone();

    let mut call = answered("w0", "w1", "settling@unit");
    pin(&mut call, ConfigGenerationId(1));
    let (call_ref, key) = (call.call_ref.clone(), call.limiter.key().to_string());
    assert_eq!(call.limiter.owed_release(), None, "the record states no admit");
    let bye = CustomParser::new().parse(&caller_bye(&call)).expect("a SIP message");
    let event = CallEvent::sip(bye, "10.0.0.9:5060".parse().unwrap());
    ctx.state.create(call, None);

    let failed = Failed { call_ref: Some(&call_ref), event: &event, new_call: false };
    let settled = settle_and_resume(&ctx, failed, Box::new("probe"));
    assert!(AssertUnwindSafe(settled).catch_unwind().await.is_err(), "the panic goes on");
    ctx.reaper.report(&call_ref, HandlerFailure::Panicked);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(!ctx.state.contains(&call_ref), "the verdict ended the call");
    assert_eq!(cdr.snapshot().len(), 1, "with its CDR");
    assert_eq!(*limiter.0.lock().unwrap(), vec![key], "and the release of its limiter key");
}
