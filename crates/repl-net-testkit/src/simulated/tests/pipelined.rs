//! The wire's transit: pipelined, in order.

use super::*;

/// Two frames that leave together both arrive one delay later, not one delay
/// apart.
#[tokio::test(start_paused = true)]
async fn frames_that_leave_together_arrive_together() {
    let net = SimulatedReplicationNetwork::with_delay(45);
    let (client, server, _l) = connected_pair(&net, addr(1013), addr(2013)).await;
    send_now(&*client, noop(1)).await.unwrap();
    send_now(&*client, noop(2)).await.unwrap();

    advance_settled(Duration::from_millis(44)).await;
    assert_eq!(has_frame(&*server).await, None, "delivered before its 45 ms");
    advance_settled(Duration::from_millis(2)).await;
    assert_eq!(has_frame(&*server).await, Some(noop(1)));
    assert_eq!(has_frame(&*server).await, Some(noop(2)), "the second frame queued behind");
}

/// A frame never overtakes the frame ahead of it, even when the delay
/// shrinks between their sends: it arrives with it.
#[tokio::test(start_paused = true)]
async fn a_shorter_delay_never_reorders() {
    let net = SimulatedReplicationNetwork::with_delay(50);
    let (a, b) = (addr(1014), addr(2014));
    let (client, server, _l) = connected_pair(&net, a, b).await;
    send_now(&*client, noop(1)).await.unwrap();
    net.apply_fault(Fault::Delay { src: a, dst: b, ms: 5 });
    send_now(&*client, noop(2)).await.unwrap();

    advance_settled(Duration::from_millis(10)).await;
    assert_eq!(has_frame(&*server).await, None, "the second frame overtook the first");
    advance_settled(Duration::from_millis(41)).await;
    assert_eq!(has_frame(&*server).await, Some(noop(1)));
    assert_eq!(has_frame(&*server).await, Some(noop(2)));
}
