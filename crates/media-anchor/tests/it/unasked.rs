//! A call whose opening is refused before the relay is asked, because the
//! command queue is full or behind or the breaker is open, owes no session:
//! its caller gets the 503, and its end hands the queue nothing, so the
//! relay is sent no command naming a session it was never asked to open.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, Open, Probe, RelayBacklog,
    RelayBounds, RelayCounts, Unreachable, NO_ANCHOR_REASON,
};
use b2bua_harness::{settle_until, B2buaSut};
use media_anchor::RelayAnchor;
use scenario_harness::callflow;
use tokio::time::Instant;

use crate::scene::{Anchored, ANSWER, HOP, OFFER};

/// How long the slow relay takes to answer each command.
const SLOW: Duration = Duration::from_secs(2);

/// How long the late relay takes to take each opening.
const LATE: Duration = Duration::from_secs(1);

/// The session names a port was asked to open, and those its commands
/// named.
#[derive(Clone, Default)]
struct Asked {
    opened: Arc<Mutex<BTreeSet<String>>>,
    commanded: Arc<Mutex<BTreeSet<String>>>,
}

impl Asked {
    fn opened(&self) -> BTreeSet<String> {
        self.opened.lock().unwrap().clone()
    }

    /// The names commanded that the relay was never asked to open.
    fn never_opened(&self) -> BTreeSet<String> {
        let opened = self.opened();
        self.commanded.lock().unwrap().difference(&opened).cloned().collect()
    }
}

/// The relay's anchor, taking each opening `open_after` after it is asked
/// and answering each command `send_after` after it is sent, logging both
/// on `asked`.
struct Logged {
    anchor: RelayAnchor,
    asked: Asked,
    open_after: Duration,
    send_after: Duration,
}

#[async_trait]
impl AnchorPort for Logged {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.asked.opened.lock().unwrap().insert(open.session.clone());
        tokio::time::sleep(self.open_after).await;
        self.anchor.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        self.asked.commanded.lock().unwrap().insert(command.session().to_string());
        tokio::time::sleep(self.send_after).await;
        self.anchor.send(command).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }
}

/// A B2BUA under `bounds` driving the relay's anchor through a [`Logged`]
/// port that logs on `asked`.
async fn anchored(
    name: &str,
    asked: &Asked,
    open_after: Duration,
    send_after: Duration,
    bounds: RelayBounds,
) -> Anchored {
    let asked = asked.clone();
    let port = move |anchor| {
        Arc::new(Logged { anchor, asked, open_after, send_after }) as Arc<dyn AnchorPort>
    };
    let route = move |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port).relay_bounds(bounds);
    Anchored::through(name, 8, port, route).await
}

/// One command in flight at a time, answered [`SLOW`] after it is sent: two
/// calls established leave three commands waiting, and a third call is
/// refused from the queue's state under `bounds`, counted as `refused`.
async fn a_third_call_refused_behind_a_slow_relay(
    name: &str,
    bounds: RelayBounds,
    refused: RelayCounts,
) {
    let asked = Asked::default();
    let bounds = RelayBounds { in_flight: 1, send: SLOW * 2, ..bounds };
    let anchored = anchored(name, &asked, Duration::ZERO, SLOW, bounds).await;
    let scene = &anchored.scene;
    let establish = || {
        callflow::Call::new(&scene.alice, &scene.bob, scene.b2bua.addr)
            .offer(OFFER)
            .answer(ANSWER)
            .establish()
    };
    let backlog = || scene.b2bua.relay_backlog().expect("the worker is given the relay");

    let mut first = establish().await;
    let mut second = establish().await;
    let before = backlog();
    assert_eq!((before.in_flight, before.waiting), (1, 3), "one far address sent");

    let mut call =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    assert_eq!(call.expect(503).await.reason(), NO_ANCHOR_REASON);
    scene.h.advance(HOP).await;
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    assert_eq!(backlog().waiting, before.waiting, "the refused call's end queues nothing");
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!(
        (counts.refused_behind, counts.refused_full),
        (refused.refused_behind, refused.refused_full)
    );

    for dialog in [&mut first, &mut second] {
        scene.hangup(dialog).await;
    }
    scene.h.advance(SLOW * 8).await;
    assert_eq!(backlog(), RelayBacklog::default(), "every command admitted was sent");
    assert_eq!(asked.opened().len(), 2, "the refused call's session is never asked for");
    assert_eq!(asked.never_opened(), BTreeSet::new(), "no command names a session never opened");
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_call_refused_behind_the_relay_s_command_queue_owes_no_session() {
    let bounds = RelayBounds {
        admit_pending: 2,
        admit_wait: Duration::from_secs(60),
        ..RelayBounds::default()
    };
    let refused = RelayCounts { refused_behind: 1, ..RelayCounts::default() };
    a_third_call_refused_behind_a_slow_relay(
        "anchored-refused-behind-owes-nothing",
        bounds,
        refused,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_call_refused_by_a_full_relay_command_queue_owes_no_session() {
    let bounds = RelayBounds {
        queue_cap: 2,
        admit_pending: 1,
        admit_wait: Duration::from_secs(60),
        ..RelayBounds::default()
    };
    let refused = RelayCounts { refused_full: 1, ..RelayCounts::default() };
    a_third_call_refused_behind_a_slow_relay("anchored-refused-full-owes-nothing", bounds, refused)
        .await;
}

/// Three openings in a row miss their bound and open the breaker; each of
/// those calls still owes its session, which the relay grants late and is
/// released. The fourth call is refused at once by the breaker, before the
/// relay is asked, and owes nothing.
#[tokio::test(start_paused = true)]
async fn a_call_refused_by_the_open_breaker_owes_no_session() {
    let asked = Asked::default();
    let anchored = anchored(
        "anchored-refused-by-the-breaker-owes-nothing",
        &asked,
        LATE,
        Duration::ZERO,
        RelayBounds::default(),
    )
    .await;
    let scene = &anchored.scene;
    let bound = RelayBounds::default().open;
    for (missed, waited) in [(true, bound), (true, bound), (true, bound), (false, Duration::ZERO)] {
        let sent = Instant::now();
        let mut call =
            scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
        assert_eq!(call.expect(503).await.reason(), NO_ANCHOR_REASON);
        assert_eq!(sent.elapsed(), HOP + waited + HOP, "missed at its bound: {missed}");
        settle_until(|| scene.b2bua.is_reaped()).await;
    }
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    assert_eq!(asked.opened().len(), 3, "the breaker refused the fourth before asking");

    scene.h.advance(LATE).await;
    let probe = anchored.anchor.probe().await.unwrap();
    assert_eq!((probe.granted, probe.released), (3, 3), "each late grant is released");
    assert_eq!(asked.never_opened(), BTreeSet::new(), "no command names a session never opened");
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}
