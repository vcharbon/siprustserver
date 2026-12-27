//! What a stalled direction holds of a stream opened from an ephemeral port.

use super::*;

#[tokio::test(start_paused = true)]
async fn attributed_stream_obeys_a_stall_named_on_the_listen_pair() {
    let net = SimulatedReplicationNetwork::with_delay(1);
    let (a, b) = (addr(3101), addr(3201));
    net.declare_endpoint("A", a);
    net.declare_endpoint("B", b);
    let listener = net.listen(b).await.unwrap();
    let (client, server) = attributed_pair(&net, &*listener, b, "A").await;

    net.apply_fault(Fault::Stall { src: b, dst: a });
    for i in 0..3 {
        send_now(&*server, noop(i)).await.unwrap();
    }
    advance_settled(Duration::from_millis(50)).await;
    assert_eq!(
        has_frame(&*client).await,
        None,
        "a stall named on the listen pair did not reach the attributed stream: a frame \
             landed"
    );
    net.apply_fault(Fault::Resume { src: b, dst: a });
    advance_settled(Duration::from_millis(50)).await;
    for i in 0..3 {
        assert_eq!(client.recv().await, Some(noop(i)), "in order after the resume");
    }
}

/// A machine that went silent closes nothing its peer can read: the end of the stream is
/// behind the stall like the frames before it.
#[tokio::test(start_paused = true)]
async fn a_stall_holds_the_end_of_the_stream() {
    let net = SimulatedReplicationNetwork::with_delay(1);
    let (a, b) = (addr(3105), addr(3205));
    net.declare_endpoint("A", a);
    net.declare_endpoint("B", b);
    let listener = net.listen(b).await.unwrap();
    for sent in [None, Some(noop(1))] {
        let (client, server) = attributed_pair(&net, &*listener, b, "A").await;
        net.apply_fault(Fault::Stall { src: b, dst: a });
        if let Some(frame) = &sent {
            send_now(&*server, frame.clone()).await.unwrap();
        }
        drop(server);
        advance_settled(Duration::from_secs(60)).await;
        let read = tokio::time::timeout(Duration::from_micros(1), client.recv()).await;
        assert!(read.is_err(), "neither a frame nor the end: {read:?}");
        net.apply_fault(Fault::Resume { src: b, dst: a });
        advance_settled(Duration::from_millis(10)).await;
        if sent.is_some() {
            assert_eq!(client.recv().await, sent);
        }
        assert_eq!(client.recv().await, None, "the end, once let through");
    }
}

#[tokio::test(start_paused = true)]
async fn a_served_stall_holds_only_what_the_listener_serves() {
    let net = SimulatedReplicationNetwork::with_delay(1);
    let (a, b) = (addr(3103), addr(3203));
    net.declare_endpoint("A", a);
    net.declare_endpoint("B", b);
    let at_b = net.listen(b).await.unwrap();
    let at_a = net.listen(a).await.unwrap();
    let (a_pulls, b_serves) = attributed_pair(&net, &*at_b, b, "A").await;
    let (b_pulls, a_serves) = attributed_pair(&net, &*at_a, a, "B").await;

    net.apply_fault(Fault::StallServed { src: b, dst: a });
    send_now(&*b_serves, noop(1)).await.unwrap();
    send_now(&*a_pulls, noop(2)).await.unwrap();
    send_now(&*b_pulls, noop(3)).await.unwrap();
    send_now(&*a_serves, noop(4)).await.unwrap();
    advance_settled(Duration::from_millis(50)).await;
    assert_eq!(has_frame(&*a_pulls).await, None, "what B's listener serves A is held");
    assert_eq!(b_serves.recv().await, Some(noop(2)), "A's requests still reach B");
    assert_eq!(a_serves.recv().await, Some(noop(3)), "B's requests still reach A");
    assert_eq!(b_pulls.recv().await, Some(noop(4)), "A's listener still serves B");

    net.apply_fault(Fault::Resume { src: b, dst: a });
    advance_settled(Duration::from_millis(50)).await;
    assert_eq!(a_pulls.recv().await, Some(noop(1)), "the held frame lands on the resume");
}
