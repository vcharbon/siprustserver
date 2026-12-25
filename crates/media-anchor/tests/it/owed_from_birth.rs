//! A relay session is owed from the call's birth: an opening turn that the
//! relay answered and that never lands what the relay granted still ends
//! with the session released. The turn panics once the relay allocated, or
//! the setup budget runs out while the allocation, one side held, is still
//! awaited; either way the caller is answered 503 from the record her
//! INVITE's turn created. A call its decision refuses in that turn owes no
//! session and asks the relay for nothing.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, Open, Probe, RelayBounds,
    Unreachable,
};
use b2bua::decision::test_adapter::reject;
use b2bua::decision::ScriptedDecisionEngine;
use b2bua_harness::{settle_until, B2buaSut};
use media_anchor::RelayAnchor;
use media_relay::RelayHandle;
use media_relay_core::Side;

use crate::scene::{Anchored, HOP, OFFER};

/// The relay's anchor, whose opening turn panics once the relay granted the
/// allocation it forwarded.
struct Granted {
    anchor: RelayAnchor,
}

#[async_trait]
impl AnchorPort for Granted {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        let granted = self.anchor.open(open).await;
        assert!(granted.is_ok(), "the relay grants the call its session");
        panic!("the opening turn panics once the relay allocated");
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.anchor.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }
}

/// The relay's anchor, whose allocation takes the session's side A on
/// `relay` and is never answered: the setup stops between its two sides.
struct SideAOnly {
    anchor: RelayAnchor,
    relay: Arc<OnceLock<RelayHandle>>,
}

#[async_trait]
impl AnchorPort for SideAOnly {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        let relay = self.relay.get().expect("the scene's relay is handed over");
        let side_a = relay.allocate(RelayAnchor::relay_session(&open.session), Side::A).await;
        assert!(side_a.is_ok(), "the relay grants the session's side A");
        std::future::pending().await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.anchor.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }
}

/// The setup budget of the scene's calls.
const BUDGET: Duration = Duration::from_secs(2);

/// A B2BUA driving the port `port` makes of the relay's anchor, under a
/// setup budget of [`BUDGET`], which ends an opening's wait before the
/// opening's own bound does.
async fn anchored(name: &str, port: impl FnOnce(RelayAnchor) -> Arc<dyn AnchorPort>) -> Anchored {
    let budget = |c: &mut b2bua::config::B2buaConfig| {
        c.call_control_timeout_ms = i64::try_from(BUDGET.as_millis()).unwrap();
    };
    let bounds = RelayBounds { open: BUDGET * 2, ..RelayBounds::default() };
    let build = move |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(budget).relay_bounds(bounds)
    };
    Anchored::through(name, 8, port, build).await
}

#[tokio::test(start_paused = true)]
async fn an_opening_turn_that_panics_after_its_allocation_releases_the_session() {
    let port = |anchor| Arc::new(Granted { anchor }) as Arc<dyn AnchorPort>;
    let anchored = anchored("anchored-opening-panic", port).await;
    let scene = &anchored.scene;
    scene.b2bua.expect_handler_panics();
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
async fn a_setup_budget_spent_between_the_two_sides_releases_what_the_relay_holds() {
    let relay = Arc::new(OnceLock::new());
    let handed = relay.clone();
    let port = |anchor| Arc::new(SideAOnly { anchor, relay: handed }) as Arc<dyn AnchorPort>;
    let anchored = anchored("anchored-budget-between-the-sides", port).await;
    assert!(relay.set(anchored.relay.clone()).is_ok(), "the relay is handed over once");
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    scene.h.advance(HOP * 3).await;
    assert_eq!(anchored.sessions().await, 1, "the relay holds the session's side A");
    scene.h.advance(BUDGET).await;
    let refused = call.expect(503).await;
    assert_eq!(refused.reason(), b2bua::anchor::NO_ANCHOR_REASON);
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    assert_eq!(anchored.sessions().await, 0, "the session the relay held is released");
    anchored.finish().await;
}

/// What a port was asked.
#[derive(Clone, Default)]
struct Asked {
    allocations: Arc<AtomicUsize>,
    commands: Arc<AtomicUsize>,
}

/// The relay's anchor, counting what it is asked on `asked`.
struct Counted {
    anchor: RelayAnchor,
    asked: Asked,
}

#[async_trait]
impl AnchorPort for Counted {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.asked.allocations.fetch_add(1, Ordering::Relaxed);
        self.anchor.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.asked.commands.fetch_add(1, Ordering::Relaxed);
        self.anchor.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }
}

/// The birth turn's decision refuses the call: the creation write owed the
/// session, and the turn that refuses it owes none, so the relay is asked
/// for nothing, a release included.
#[tokio::test(start_paused = true)]
async fn a_call_its_decision_refuses_at_birth_asks_the_relay_for_nothing() {
    let asked = Asked::default();
    let counted = asked.clone();
    let port = move |anchor| Arc::new(Counted { anchor, asked: counted }) as Arc<dyn AnchorPort>;
    let build = |_| {
        let refusing = ScriptedDecisionEngine::builder().fallback(|_| reject(403, "Forbidden"));
        B2buaSut::builder(Arc::new(refusing.build()))
    };
    let anchored = Anchored::through("anchored-refused-at-birth", 8, port, build).await;
    let scene = &anchored.scene;
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    call.expect(403).await;
    settle_until(|| scene.b2bua.is_reaped()).await;
    scene.h.advance(HOP).await;
    assert_eq!(asked.allocations.load(Ordering::Relaxed), 0, "no session is allocated");
    assert_eq!(asked.commands.load(Ordering::Relaxed), 0, "no release of a session never asked");
    anchored.finish().await;
}
