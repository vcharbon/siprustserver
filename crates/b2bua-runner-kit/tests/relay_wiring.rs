//! The kit hands a runner's media relay to the worker it spawns: a worker
//! spawned with one holds it (its command queue reads), one spawned with
//! none, or through `spawn`, holds none. Its own target: it sets the process
//! environment. Real sockets, nothing awaited on them.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, MediaRelay, NoticeAddress, Open,
    Probe, RelayBacklog, RelayCounts, Unreachable,
};
use b2bua::decision::ScriptedDecisionEngine;
use b2bua_runner_kit::{ConfigCheck, RunnerBase, RunnerEnv};

/// A relay pair that grants nothing; the worker never asks it here.
struct Refusing;

#[async_trait]
impl AnchorPort for Refusing {
    fn pair(&self) -> &str {
        "pair-a"
    }

    async fn open(&self, _open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        Err(AnchorRefused("no session in this test".into()))
    }

    async fn send(&self, _command: &AnchorCommand) -> Result<Answer, Unreachable> {
        Ok(Answer::NotHeld)
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(BTreeSet::new())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        Ok(Probe::default())
    }
}

/// A runner bound on the loopback, standalone.
async fn bound() -> RunnerBase {
    let env = RunnerEnv::from_env().expect("the environment reads");
    env.bind("relay-wiring").await.expect("bound")
}

/// The worker `spawn` makes on a runner of its own.
async fn worker(
    spawn: impl FnOnce(&RunnerBase, b2bua::B2buaDeps) -> Result<Arc<b2bua::B2buaCore>, String>,
) -> Arc<b2bua::B2buaCore> {
    let base = bound().await;
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 9));
    let deps = base.deps(decision, None).await;
    spawn(&base, deps).expect("spawned")
}

/// The one test of this target: it sets the environment before any thread
/// reads it.
#[tokio::test]
async fn the_relay_given_to_the_spawn_is_the_workers_and_none_leaves_it_unanchored() {
    for (key, value) in [
        ("B2BUA_LISTEN", "127.0.0.1:0"),
        ("B2BUA_METRICS", "127.0.0.1:0"),
        ("B2BUA_ADVERTISE", "127.0.0.1:5060"),
        ("B2BUA_ADMIN", "127.0.0.1:0"),
        ("B2BUA_MODE", "standalone"),
    ] {
        std::env::set_var(key, value);
    }
    let relay = MediaRelay::new(Arc::new(Refusing), NoticeAddress::new("127.0.0.1:5060"));

    let anchored =
        worker(|base, deps| base.spawn_anchored(deps, Vec::new(), ConfigCheck::new(), Some(relay)))
            .await;
    assert_eq!(anchored.relay_counts(), Some(RelayCounts::default()));
    assert_eq!(anchored.relay_backlog(), Some(RelayBacklog::default()));

    let given_none =
        worker(|base, deps| base.spawn_anchored(deps, Vec::new(), ConfigCheck::new(), None)).await;
    assert_eq!(given_none.relay_counts(), None);

    let plain = worker(|base, deps| base.spawn(deps, Vec::new(), ConfigCheck::new())).await;
    assert_eq!(plain.relay_counts(), None);
}
