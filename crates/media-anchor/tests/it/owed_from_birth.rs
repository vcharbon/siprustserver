//! A relay session is owed from the call's birth: an opening turn that the
//! relay answered and that never lands what the relay granted still ends
//! with the session released. The turn panics once the relay allocated, or
//! the setup budget runs out while the allocation is still awaited; either
//! way the caller is answered 503 from the record her INVITE's turn created.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused};
use b2bua_harness::{settle_until, B2buaSut};
use media_anchor::RelayAnchor;

use crate::scene::{Anchored, HOP, OFFER};

/// What a port does once the relay granted the allocation it forwarded.
#[derive(Clone, Copy)]
enum Then {
    /// The turn panics.
    Panic,
    /// The allocation is never answered.
    Hang,
}

/// The relay's anchor, its allocation answered by `then` once the relay
/// granted it.
struct Granted {
    anchor: RelayAnchor,
    then: Then,
}

#[async_trait]
impl AnchorPort for Granted {
    async fn allocate(&self, call: &str) -> Result<AnchorGrant, AnchorRefused> {
        let granted = self.anchor.allocate(call).await;
        assert!(granted.is_ok(), "the relay grants the call its session");
        match self.then {
            Then::Panic => panic!("the opening turn panics once the relay allocated"),
            Then::Hang => std::future::pending().await,
        }
    }

    fn command(&self, command: AnchorCommand) {
        self.anchor.command(command);
    }
}

/// The setup budget of the scene's calls.
const BUDGET: Duration = Duration::from_secs(2);

/// A B2BUA whose relay port answers its allocations by `then`, under a setup
/// budget of [`BUDGET`].
async fn anchored(name: &str, then: Then) -> Anchored {
    let port = move |anchor| Arc::new(Granted { anchor, then }) as Arc<dyn AnchorPort>;
    let budget = |c: &mut b2bua::config::B2buaConfig| {
        c.call_control_timeout_ms = i64::try_from(BUDGET.as_millis()).unwrap();
    };
    let build = move |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port).tune(budget);
    Anchored::through(name, 8, port, build).await
}

#[tokio::test(start_paused = true)]
async fn an_opening_turn_that_panics_after_its_allocation_releases_the_session() {
    let anchored = anchored("anchored-opening-panic", Then::Panic).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    call.try_expect_final(503).await.expect("alice is answered 503");
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    assert_eq!(scene.b2bua.metrics().handler_panics_total(), 1, "the opening turn panicked");
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    assert_eq!(anchored.sessions().await, 0, "the panicked turn's session is released");
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_setup_budget_spent_inside_the_allocation_releases_what_the_relay_holds() {
    let anchored = anchored("anchored-budget-in-allocation", Then::Hang).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    scene.h.advance(HOP * 3).await;
    assert_eq!(anchored.sessions().await, 1, "the relay allocated the session");
    scene.h.advance(BUDGET).await;
    let refused = call.expect(503).await;
    assert_eq!(refused.reason(), b2bua::anchor::NO_ANCHOR_REASON);
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    assert_eq!(anchored.sessions().await, 0, "the session the relay held is released");
    anchored.finish().await;
}
