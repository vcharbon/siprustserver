//! The stamp each strategy has a caller write: a caller dialling under
//! Request-URI user correlation puts its call's key on the wire as the
//! Request-URI user of its INVITE.

use std::sync::Arc;

use scenario_harness::loadbind::AgentBinder;
use scenario_harness::realcall::CallEnv;
use sip_clock::Clock;
use sip_mux::{CallRouting, Correlation, LegInfo};

use crate::wire::{called, callers, first_line, response, sut, Scene, RECV};

const KEY: &str = "5550861";

/// Alice's INVITE, stamped as the Request-URI user strategy states and
/// routed through the system, reaches the system dialling the call's key as
/// its Request-URI user; the system refuses it and alice ACKs the 486.
#[tokio::test(start_paused = true)]
async fn a_caller_stamped_for_the_request_uri_user_dials_its_key() {
    let scene = Scene::new(Correlation::ruri_user()).await;
    let routing = CallRouting::new(KEY).leg(called(), "bob");
    let binder =
        AgentBinder::mux(Arc::new(scene.core.network(routing)), Clock::test_at(0), RECV, false);
    let alice = binder.agent("alice", &callers().to_string()).await;
    let bob = binder.agent("bob", &called().to_string()).await;
    let mut env = CallEnv::for_functional(&alice, &bob, None, sut(), "X-Unstamped", KEY);
    env.stamp = Correlation::ruri_user().stamp(KEY);

    let mut call = env.outgoing_invite(&["bob"], alice.invite(&bob)).send().await;
    let invite = scene.sut_recv().await;
    assert!(first_line(&invite).starts_with("INVITE "), "{}", first_line(&invite));
    assert_eq!(LegInfo::new(&invite).ruri_user().as_deref(), Some(KEY));
    scene.sut_send(&response(&invite, 486, "s1"), callers()).await;
    call.expect(486).await;
    let ack = scene.sut_recv().await;
    assert!(first_line(&ack).starts_with("ACK "), "{}", first_line(&ack));
    assert_eq!(LegInfo::new(&ack).ruri_user().as_deref(), Some(KEY), "the ACK's Request-URI");
}
