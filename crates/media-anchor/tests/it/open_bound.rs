//! An opening the relay answers late: the caller is answered 503 at the
//! opening's own bound, not at her setup budget's end, and the session the
//! relay grants after that is released by its name once the grant lands,
//! the call that asked for it being over.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, Open, Probe, RelayBounds,
    Unreachable,
};
use b2bua_harness::{settle_until, B2buaSut};
use media_anchor::RelayAnchor;
use tokio::time::Instant;

use crate::scene::{Anchored, HOP, OFFER};

/// When the relay takes an opening, after it is asked.
const LATE: Duration = Duration::from_secs(1);

/// The relay's anchor, taking each opening [`LATE`] after it is asked: the
/// relay holds nothing of the session until then.
struct Late {
    anchor: RelayAnchor,
}

#[async_trait]
impl AnchorPort for Late {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        tokio::time::sleep(LATE).await;
        self.anchor.open(open).await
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

#[tokio::test(start_paused = true)]
async fn a_relay_answering_late_gives_a_503_at_the_bound_and_its_late_grant_is_released() {
    let port = |anchor| Arc::new(Late { anchor }) as Arc<dyn AnchorPort>;
    let route = |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port);
    let anchored = Anchored::through("anchored-opening-answered-late", 8, port, route).await;
    let scene = &anchored.scene;
    let bound = RelayBounds::default().open;

    let sent = Instant::now();
    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    let refused = call.expect(503).await;
    assert_eq!(refused.reason(), b2bua::anchor::NO_ANCHOR_REASON);
    assert_eq!(sent.elapsed(), HOP + bound + HOP, "refused at the opening's own bound");
    settle_until(|| scene.b2bua.is_reaped()).await;
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    let before = anchored.anchor.probe().await.unwrap();
    assert_eq!((before.granted, before.held), (0, BTreeSet::new()), "nothing granted yet");

    scene.h.advance(LATE).await;
    let after = anchored.anchor.probe().await.unwrap();
    assert_eq!(after.granted, 1, "the relay granted the session late");
    assert_eq!(after.released, 1, "and the grant was released once it landed");
    assert_eq!(after.held, BTreeSet::new());
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}
