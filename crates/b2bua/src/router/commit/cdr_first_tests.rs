//! A turn that ends its call enqueues the CDR while the record still reads
//! live, so what finds the call meanwhile ends it whole; and the turn, once
//! fenced off there, lands nothing over that end.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use call::CallModelState;
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::sync::Notify;

use crate::cdr::{CdrRecord, CdrWriter, InMemoryCdrWriter};
use crate::config::B2buaConfig;
use crate::node::test_deps::test_deps;
use crate::router::discharge_stuck;
use crate::router::off_wire::{end, Caller, Ending};
use crate::router::test_support::{answered, NODE_SIP_ADDR};
use crate::B2buaCore;

/// Keeps what is written, the first write held until told to go on.
#[derive(Default)]
struct FirstWriteHeld {
    kept: InMemoryCdrWriter,
    held: AtomicBool,
    go_on: Notify,
}

#[async_trait]
impl CdrWriter for FirstWriteHeld {
    async fn write(&self, call: &call::Call, terminated_at: i64) {
        if !self.held.swap(true, Ordering::SeqCst) {
            self.go_on.notified().await;
        }
        self.kept.write(call, terminated_at).await;
    }
    async fn read_all(&self) -> Vec<CdrRecord> {
        self.kept.read_all().await
    }
    async fn close(&self, _: tokio::time::Instant) {}
}

#[tokio::test(start_paused = true)]
async fn a_call_discharged_while_its_cdr_is_written_stays_discharged() {
    let net = SimulatedSignalingNetwork::new(1);
    let addr = SocketAddr::from(NODE_SIP_ADDR);
    let endpoint = net.bind_udp(BindUdpOpts::new(addr, 64)).await.expect("the node's address");
    let config = B2buaConfig {
        self_ordinal: "w0".into(),
        sip_local_ip: addr.ip().to_string(),
        sip_local_port: addr.port(),
        ..Default::default()
    };
    let cdr = Arc::new(FirstWriteHeld::default());
    let mut deps = test_deps(config, Clock::test_at(0), 1);
    deps.cdr = cdr.clone();
    let core = B2buaCore::spawn(endpoint, deps).expect("one home");
    let ctx = core.router_ctx().clone();
    let call = answered("w0", "w1", "cdr-first@unit");
    let call_ref = call.call_ref.clone();
    ctx.state.create(call.clone(), None);

    let (turns, ending) = (ctx.clone(), call_ref.clone());
    let turn = tokio::spawn(async move {
        let forced = Ending::Forced { before: &call };
        let guard = turns.state.lock(&ending).await;
        end(&turns, &guard, forced, Caller::Leave, 0, &"the ending turn").await;
    });
    tokio::time::sleep(Duration::from_millis(1)).await;
    let read = ctx.state.peek(&call_ref).expect("the call is resident").state;
    assert_eq!(read, CallModelState::Active, "live until its CDR is enqueued");

    let fenced = ctx.dispatcher.in_flight().fence(turn.id()).expect("the first fence");
    assert!(discharge_stuck(&ctx, &call_ref, fenced, 0).await, "the call is discharged");
    assert_eq!(cdr.kept.snapshot().len(), 1, "with its CDR");
    cdr.go_on.notify_one();
    turn.await.expect("the turn ends");
    assert!(!ctx.state.contains(&call_ref), "the fenced turn brings nothing back");
}
