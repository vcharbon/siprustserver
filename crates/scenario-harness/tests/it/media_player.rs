//! A simulated party's player a test binds through the harness: on the
//! recording's media view, its refused sends watched by the run's ledger.

use std::sync::Arc;
use std::time::Duration;

use media_harness::{reference_clip, ClipName};
use scenario_harness::{expect_failure, Harness};
use sip_net_testkit::SendFault;

/// Carol's media, a party no agent stands for (RFC 5737).
const CAROL: &str = "192.0.2.30:49170";

#[tokio::test(start_paused = true)]
async fn a_send_the_fabric_refuses_a_player_the_test_bound_fails_the_run() {
    let refusing: SendFault = Arc::new(|_, _| Some("unreachable".into()));
    let failed = expect_failure(async {
        let h =
            Harness::with_transit_delay_and_send_fault("media-player-refused", 100, Some(refusing));
        let carol = h.media_player("carol", CAROL).await;
        let plays =
            carol.say(reference_clip(ClipName::Charlie), "192.0.2.40:49170".parse().unwrap());
        h.advance(Duration::from_secs(2)).await;
        plays.await.unwrap();
        h.finish().await;
    })
    .await;
    assert!(failed.panic.contains("refused sends: carol refused"), "{}", failed.panic);
    assert!(failed.panic.contains("declared 0"), "{}", failed.panic);
}

/// A run whose fabric refuses every send of carol's player, which says a
/// clip to an address no one binds.
async fn carol_refused(name: &str) -> Harness {
    let refusing: SendFault = Arc::new(|_, _| Some("unreachable".into()));
    let h = Harness::with_transit_delay_and_send_fault(name, 100, Some(refusing));
    let carol = h.media_player("carol", CAROL).await;
    let plays = carol.say(reference_clip(ClipName::Charlie), "192.0.2.40:49170".parse().unwrap());
    h.advance(Duration::from_secs(2)).await;
    plays.await.unwrap();
    h
}

#[tokio::test(start_paused = true)]
async fn a_player_the_test_declares_refused_by_name_passes_the_run() {
    let h = carol_refused("media-player-declared").await;
    h.declare_refused("carol", 100);
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_collecting_finish_returns_a_refused_send_as_a_gating_finding() {
    let h = carol_refused("media-player-collected").await;
    let (report, findings) = h.finish_collecting().await;
    let refused: Vec<_> = findings.iter().filter(|f| f.rule == "refused-send").collect();
    assert_eq!(refused.len(), 1, "{findings:?}");
    assert_eq!(refused[0].lane, "carol", "{findings:?}");
    assert!(!refused[0].advisory, "{findings:?}");
    assert_eq!(refused[0].detail, "refused sends: carol refused 100, declared 0", "{findings:?}");
    let listed: Vec<_> =
        report.rfc_findings().iter().filter(|f| f.rule == "refused-send").collect();
    assert_eq!(listed, refused, "the report lists what the collecting finish returns");
}

#[tokio::test(start_paused = true)]
async fn a_player_bound_as_a_name_the_run_already_gives_is_refused_at_bind() {
    let twice = expect_failure(async {
        let h = Harness::new("media-player-twice");
        let _carol = h.media_player("carol", CAROL).await;
        h.media_player("carol", "192.0.2.31:49170").await;
    })
    .await;
    assert!(
        twice.panic.contains("a media player is bound as carol, a name the run"),
        "{}",
        twice.panic
    );
    let agents = expect_failure(async {
        let h = Harness::new("media-player-agent-lane");
        let alice = h.agent_auto("alice").await;
        alice.media().bind().await;
        h.media_player("alice-media", CAROL).await;
    })
    .await;
    let taken = "a media player is bound as alice-media, a name the run";
    assert!(agents.panic.contains(taken), "{}", agents.panic);
}
