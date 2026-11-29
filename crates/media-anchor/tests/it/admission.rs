//! A relay that answers each command slowly while calls arrive faster than
//! it serves them: a new call is refused 503 once more commands wait than
//! the admission bound, the calls admitted before complete with both far
//! addresses stated and their releases sent, and admission resumes once the
//! queue is back under its bounds.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, Open, Probe, RelayBacklog,
    RelayBounds, Unreachable, NO_ANCHOR_REASON,
};
use b2bua_harness::B2buaSut;
use media_anchor::RelayAnchor;
use scenario_harness::callflow;

use crate::scene::{Anchored, ANSWER, OFFER};

/// How long the relay takes to answer each command.
const SLOW: Duration = Duration::from_secs(2);

/// The relay's anchor, answering each command [`SLOW`] after it is sent,
/// and keeping every command it answered.
struct Slow {
    anchor: RelayAnchor,
    answered: Arc<Mutex<Vec<AnchorCommand>>>,
}

#[async_trait]
impl AnchorPort for Slow {
    fn pair(&self) -> &str {
        self.anchor.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.anchor.open(open).await
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        tokio::time::sleep(SLOW).await;
        let answer = self.anchor.send(command).await;
        self.answered.lock().unwrap().push(command.clone());
        answer
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.anchor.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.anchor.probe().await
    }
}

/// Per session name, the far addresses and the releases answered.
fn by_session(answered: &[AnchorCommand]) -> BTreeMap<String, (usize, usize)> {
    let mut sessions: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for command in answered {
        let entry = sessions.entry(command.session().to_string()).or_default();
        match command {
            AnchorCommand::Far(_) => entry.0 += 1,
            AnchorCommand::Release(_) => entry.1 += 1,
            AnchorCommand::Unaddressed(_) => {}
        }
    }
    sessions
}

/// One command in flight at a time, each answered within the send bound, so
/// the relay serves one command per [`SLOW`]: each call establishes in under
/// a second and hands over two far addresses. Two calls leave three
/// waiting; the third is refused.
#[tokio::test(start_paused = true)]
async fn a_call_behind_a_slow_relay_s_backlog_is_refused_and_the_calls_admitted_complete() {
    let answered = Arc::new(Mutex::new(Vec::new()));
    let log = answered.clone();
    let port = move |anchor| Arc::new(Slow { anchor, answered: log }) as Arc<dyn AnchorPort>;
    let bounds = RelayBounds {
        in_flight: 1,
        admit_pending: 2,
        admit_wait: Duration::from_secs(60),
        send: SLOW * 2,
        ..RelayBounds::default()
    };
    let route = move |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port).relay_bounds(bounds);
    let anchored =
        Anchored::through("anchored-admission-behind-a-slow-relay", 8, port, route).await;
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
    assert_eq!((backlog().in_flight, backlog().waiting), (1, 3), "one far address sent");

    let mut refused =
        scene.alice.invite(&scene.bob).with_sdp(OFFER).through(scene.b2bua.addr).send().await;
    assert_eq!(refused.expect(503).await.reason(), NO_ANCHOR_REASON);
    assert!(scene.bob.try_receive_tolerating("INVITE", &[]).await.is_none(), "bob is not dialled");
    let counts = scene.b2bua.relay_counts().expect("the worker is given the relay");
    assert_eq!((counts.refused_behind, counts.refused_full), (1, 0));

    scene.h.advance(SLOW * 5).await;
    assert_eq!(backlog(), RelayBacklog::default(), "the backlog drained");
    let mut third = establish().await;
    scene.h.advance(SLOW * 2).await;
    assert_eq!(backlog(), RelayBacklog::default(), "the third call's far addresses are sent");
    for dialog in [&mut first, &mut second, &mut third] {
        scene.hangup(dialog).await;
    }
    scene.h.advance(SLOW * 6).await;

    let sessions = by_session(&answered.lock().unwrap());
    let admitted: Vec<_> = sessions.values().filter(|(fars, _)| *fars > 0).collect();
    assert_eq!(admitted, [&(2, 1); 3], "each admitted call's two sides, then its release");
    assert_eq!(sessions.len(), 4, "and the refused call's release: {sessions:?}");
    assert_eq!(anchored.sessions().await, 0);
    anchored.finish().await;
}
