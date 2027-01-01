//! The reaped check covers the tasks that send to the media relay: one that
//! panicked, its command sent again since, fails a run that does not declare
//! it.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, Open, Probe, Unreachable,
};
use b2bua_harness::B2buaSut;
use media_anchor::RelayAnchor;

use crate::scene::Anchored;

/// The relay's anchor, whose first send panics.
struct PanicsOnce {
    anchor: RelayAnchor,
    met: Arc<AtomicBool>,
}

#[async_trait]
impl AnchorPort for PanicsOnce {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.anchor.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        assert!(self.met.swap(true, Ordering::SeqCst), "probe: the send panics");
        self.anchor.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: 1 turn(s) of the SUT panicked")]
async fn a_send_to_the_relay_that_panics_fails_the_reaped_check() {
    let met = Arc::new(AtomicBool::new(false));
    let seen = met.clone();
    let port = |anchor| Arc::new(PanicsOnce { anchor, met: seen }) as Arc<dyn AnchorPort>;
    let route = |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port);
    let anchored = Anchored::through("reaped-relay-panic", 8, port, route).await;
    let mut dialog = anchored.scene.establish().await;
    anchored.scene.hangup(&mut dialog).await;
    anchored.scene.h.advance(Duration::from_secs(1)).await;
    assert!(met.load(Ordering::SeqCst), "a send panicked");
    assert_eq!(anchored.sessions().await, 0, "the session was released since");
    anchored.finish().await;
}
