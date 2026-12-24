//! A failure of an authenticated peer is counted under its name: the address it came
//! from is a port of its own choice, a new one each time it connects.

use super::*;

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Timer F (RFC 3261 §17.1.2.2), plus one.
const TIMER_F: Duration = Duration::from_secs(33);

#[tokio::test(start_paused = true)]
async fn a_silent_peer_is_counted_by_its_name() {
    let mut s = Scene::new("known-peers-failures").await;
    s.reached_where_connected();
    let (_hers, _his) = s.established().await;
    s.h.advance(KEEPALIVE_INTERVAL).await;
    let _silent = s.alice.heard().await;
    s.bob.receive("OPTIONS").await.respond(200, "OK").await;
    s.h.advance(TIMER_F).await;
    s.bob.receive_tolerating("BYE", &["OPTIONS"]).await.respond(200, "OK").await;
    s.h.advance(TIMER_F).await;

    let text = s.sut.metrics().prometheus_text();
    let failures: Vec<_> =
        text.lines().filter(|line| line.starts_with("b2bua_peer_failures_total{")).collect();
    let of = |kind: &str| {
        let row = format!(
            "b2bua_peer_failures_total{{peer=\"box1\",scope=\"external\",kind=\"{kind}\"}} "
        );
        failures.iter().filter(|line| line.starts_with(&row)).count()
    };
    assert_eq!((of("keepalive_timeout"), of("response_timeout")), (1, 1), "{failures:?}");
    assert!(!failures.iter().any(|line| line.contains("192.0.2.")), "{failures:?}");
    s.finish().await;
}
