//! What an opening, or a renewal, awaited past its bound owes its session.

use super::*;
use crate::anchor::opening::await_late;

/// Given up, it is counted once; the release it owes is the call's own where
/// that one is still tried, and nothing is sent once it is given up.
#[tokio::test(start_paused = true)]
async fn an_opening_a_dead_relay_never_answers_is_counted_once_and_its_release_ends() {
    let port = Arc::new(Scripted { down: true.into(), ..Scripted::default() });
    let bounds = RelayBounds::default();
    let queue = idle(&port, bounds);
    start(&queue);
    let never = Box::pin(std::future::pending::<Result<(), AnchorRefused>>());
    await_late(queue.late_open("a"), "a".to_string(), never);
    queue.push(AnchorCommand::Release(Release::new("a")));
    for _ in 0..200 {
        advance_settled(bounds.retry / 50).await;
    }
    let counts = queue.counts();
    assert_eq!((counts.openings_given_up, counts.releases_given_up), (1, 1));
    assert_eq!((queue.commands(), queue.unsent()), (0, 0));
    let most = bounds.retry.as_secs() / BACKOFF_MAX.as_secs() + 6;
    let sent = port.sent().len();
    assert!(u64::try_from(sent).unwrap() <= most, "{sent} sends, at most {most}");
    advance_settled(bounds.retry * 10).await;
    assert_eq!(port.sent().len(), sent, "and none after");
}

/// A release handed over while the session was held for its renewal leaves
/// before the renewal settles, as one handed over later does.
#[tokio::test(start_paused = true)]
async fn a_release_handed_over_before_a_renewal_was_missed_is_sent_again_once_it_is_refused() {
    let port = Arc::new(Scripted::default());
    let queue = idle(&port, RelayBounds::default());
    start(&queue);
    let release = || AnchorCommand::Release(Release::new("a"));
    let hold = queue.hold("a");
    queue.push(release());
    let refused = Box::pin(async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        Err::<(), _>(AnchorRefused("the session was released".to_string()))
    });
    await_late(queue.late_open("a"), "a".to_string(), refused);
    drop(hold);
    settle().await;
    assert_eq!(port.sent(), [release()]);
    advance_settled(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(port.sent(), [release(), release()]);
}
