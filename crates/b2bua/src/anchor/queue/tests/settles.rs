//! How a send in flight settles: abandoned at a flush's bound, overtaken by
//! a newer statement of its side or by its name's release, or cut by a
//! dispatcher that panics under the queue's own supervisor.

use super::*;

/// A flush gives up the send in flight at its bound: the name sends nothing
/// more while that send runs, so a newer far address of the name waits.
#[tokio::test(start_paused = true)]
async fn a_name_given_up_in_flight_at_a_flush_bound_has_one_send_in_flight() {
    let port = Arc::new(Scripted::gated());
    let queue = idle(&port, RelayBounds::default());
    start(&queue);
    queue.push(far("a", AnchorSideId::Caller, 49170));
    settle().await;
    let flush = queue.flush(Duration::from_millis(100)).await;
    assert_eq!(flush.given_up, 1, "the send in flight is given up at the bound");
    queue.push(far("a", AnchorSideId::Caller, 49172));
    settle().await;
    assert!(!port.overlapped.load(Ordering::SeqCst), "two sends of one name: {:?}", port.sent());
    assert_eq!(port.sent(), [far("a", AnchorSideId::Caller, 49170)], "the newer one waits");
    assert_eq!(queue.unsent(), 1, "the newer one is what a flush waits for");
}

/// The late answer of a send given up at a flush's bound settles it: its
/// name's newer far address then goes, the one send of the name in flight.
#[tokio::test(start_paused = true)]
async fn the_late_answer_of_a_send_given_up_at_a_flush_bound_lets_its_name_send_again() {
    let port = Arc::new(Scripted::gated());
    let queue = idle(&port, RelayBounds::default());
    start(&queue);
    queue.push(far("a", AnchorSideId::Caller, 49170));
    settle().await;
    queue.flush(Duration::from_millis(100)).await;
    queue.push(far("a", AnchorSideId::Caller, 49172));
    settle().await;
    port.let_go(1);
    settle().await;
    assert_eq!(queue.backlog().in_flight, 1, "the newer send is in flight");
    let sent = [far("a", AnchorSideId::Caller, 49170), far("a", AnchorSideId::Caller, 49172)];
    assert_eq!(port.sent(), sent);
    assert_eq!(given_up(&queue), (0, 1), "the abandoned send is counted once");
}

/// A send given up at a flush's bound that then fails at its send bound
/// is not sent again, nor counted again: the newer far address of its name
/// goes at once, and the older one never lands after it.
#[tokio::test(start_paused = true)]
async fn a_send_given_up_at_a_flush_bound_that_then_fails_is_not_sent_again() {
    let port = Arc::new(Scripted { hang_next: AtomicBool::new(true), ..Scripted::default() });
    let bounds = RelayBounds::default();
    let queue = idle(&port, bounds);
    start(&queue);
    queue.push(far("a", AnchorSideId::Caller, 49170));
    settle().await;
    queue.flush(Duration::from_millis(100)).await;
    queue.push(far("a", AnchorSideId::Caller, 49172));
    advance_settled(bounds.send).await;
    settle().await;
    let sent = [far("a", AnchorSideId::Caller, 49170), far("a", AnchorSideId::Caller, 49172)];
    assert_eq!(port.sent(), sent, "the newer one goes once the abandoned send failed");
    assert_eq!(given_up(&queue), (0, 1), "the abandoned send is counted once");
    assert_eq!(queue.counts().failed_sends, 1);
    assert_eq!(queue.commands(), 0);
    assert_eq!(queue.flush(Duration::from_millis(100)).await.given_up, 0, "nothing left");
}

/// Name `a`'s far address, handed over to `queue`, failing on `port` past
/// the retry bound until its fifth send is in flight; how many of its sends
/// went.
async fn failing_past_the_retry_bound(port: &Scripted, queue: &CommandQueue) -> usize {
    let caller = far("a", AnchorSideId::Caller, 49170);
    queue.push(caller.clone());
    settle().await;
    for _ in 0..1000 {
        if port.times(&caller) == 5 {
            break;
        }
        advance_settled(Duration::from_millis(10)).await;
    }
    port.times(&caller)
}

/// A far address in flight when its name's release is handed over is
/// dropped by the release: its failure past the retry bound counts nothing.
#[tokio::test(start_paused = true)]
async fn a_far_address_overtaken_by_its_release_is_not_a_statement_given_up() {
    let port = Arc::new(Scripted { delay: Duration::from_millis(100), ..Scripted::default() });
    port.refused.lock().unwrap().insert("a".to_string());
    let retry = Duration::from_secs(2);
    let queue = idle(&port, RelayBounds { retry, ..RelayBounds::default() });
    start(&queue);
    assert_eq!(failing_past_the_retry_bound(&port, &queue).await, 5, "the fifth is in flight");
    assert_eq!(queue.backlog().in_flight, 1);
    queue.push(release("a"));
    advance_settled(Duration::from_millis(150)).await;
    assert_eq!(given_up(&queue), (0, 0), "the far address was dropped by the release");
    assert_eq!(queue.counts().failed_sends, 5);
}

/// A far address in flight when a newer one of its side is handed over is
/// dropped by it: its failure past the retry bound counts nothing, and the
/// newer one is counted once, at its own failure.
#[tokio::test(start_paused = true)]
async fn a_far_address_overtaken_by_a_newer_one_of_its_side_is_not_a_statement_given_up() {
    let port = Arc::new(Scripted { delay: Duration::from_millis(100), ..Scripted::default() });
    port.refused.lock().unwrap().insert("a".to_string());
    let retry = Duration::from_secs(2);
    let queue = idle(&port, RelayBounds { retry, ..RelayBounds::default() });
    start(&queue);
    assert_eq!(failing_past_the_retry_bound(&port, &queue).await, 5, "the fifth is in flight");
    let newer = far("a", AnchorSideId::Caller, 49172);
    queue.push(newer.clone());
    advance_settled(Duration::from_millis(150)).await;
    assert_eq!(given_up(&queue), (0, 0), "the older one was dropped by the newer one");
    assert_eq!(port.times(&newer), 0, "the newer one waits its name's backoff");
    advance_settled(BACKOFF_MAX).await;
    assert_eq!(port.times(&newer), 1);
    assert_eq!(given_up(&queue), (0, 1), "the newer one, given up at its own failure");
    assert_eq!(queue.commands(), 0);
}

/// A far address whose send fails while its name's release waits is
/// dropped: the release is sent, and nothing of the name after it.
#[tokio::test(start_paused = true)]
async fn a_far_address_that_fails_while_its_release_waits_is_dropped_and_the_release_sent() {
    let port = Arc::new(Scripted { hang_next: AtomicBool::new(true), ..Scripted::default() });
    let bounds = RelayBounds::default();
    let queue = idle(&port, bounds);
    start(&queue);
    queue.push(far("a", AnchorSideId::Caller, 49170));
    settle().await;
    queue.push(release("a"));
    advance_settled(bounds.send + BACKOFF_INITIAL).await;
    settle().await;
    assert_eq!(port.sent(), [far("a", AnchorSideId::Caller, 49170), release("a")]);
    assert_eq!(given_up(&queue), (0, 0));
    assert_eq!(queue.commands(), 0);
}

/// The dispatcher [`CommandQueue::run`] supervises panics with a send in
/// flight: it is started again, the send's command goes again, and a later
/// command is sent; the run goes on.
#[tokio::test(start_paused = true)]
async fn a_dispatcher_that_panics_under_run_is_started_again_and_sends_on() {
    let port = Arc::new(Scripted { hang_next: AtomicBool::new(true), ..Scripted::default() });
    let queue = idle(&port, RelayBounds::default());
    let run = tokio::spawn(queue.clone().run());
    queue.push(release("a"));
    settle().await;
    assert_eq!(port.sent(), [release("a")], "in flight, never answered");
    queue.dispatch_panics.store(true, Ordering::SeqCst);
    queue.wake.notify_one();
    settle().await;
    assert_eq!(queue.counts().restarts, 1, "the panic is counted");
    assert_eq!(queue.backlog().waiting, 1, "the send in flight failed, its command queued");
    advance_settled(BACKOFF_INITIAL).await;
    queue.push(release("b"));
    settle().await;
    let sent = [release("a"), release("a"), release("b")];
    assert_eq!(port.sent(), sent, "sent by the dispatcher started again");
    assert_eq!(queue.commands(), 0);
    assert!(!run.is_finished(), "the run goes on");
}

/// A flush waits for a send in flight; the dispatcher panics, and the
/// relay's silence past the retry bound gives that send's command up: the
/// flush returns then, not at its own bound.
#[tokio::test(start_paused = true)]
async fn a_flush_returns_once_a_dispatcher_panic_leaves_nothing_to_send() {
    let port = Arc::new(Scripted::gated());
    let retry = Duration::from_secs(2);
    let bounds = RelayBounds { retry, send: retry * 5, ..RelayBounds::default() };
    let queue = idle(&port, bounds);
    start(&queue);
    queue.push(release("a"));
    settle().await;
    advance_settled(retry + Duration::from_millis(500)).await;
    let flushing = tokio::spawn({
        let queue = queue.clone();
        async move { queue.flush(retry * 2).await }
    });
    settle().await;
    queue.dispatch_panics.store(true, Ordering::SeqCst);
    queue.wake.notify_one();
    settle().await;
    let flush = flushing.await.unwrap();
    assert_eq!(flush, ReleaseFlush { queued: 1, given_up: 0, elapsed: Duration::ZERO });
    assert_eq!(given_up(&queue), (1, 0), "given up by the relay's silence, at the panic");
}
