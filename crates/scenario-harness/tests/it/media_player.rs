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
