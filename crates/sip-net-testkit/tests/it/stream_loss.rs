//! What a simulated connection loses and what each end learns of it, as a
//! kernel's TCP does.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sip_net::stream::{ByteListener, ByteStream, ByteStreams};
use sip_net_testkit::{Cutting, SimulatedStreams};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout, Instant};

const TRANSIT: Duration = Duration::from_millis(10);

fn at(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 5060))
}

/// A network that cuts no read, a listener at 2, and the two ends of the
/// connection 1 opened to it.
async fn connected() -> (SimulatedStreams, Box<dyn ByteListener>, ByteStream, ByteStream) {
    let net = SimulatedStreams::new(TRANSIT);
    net.cut(Cutting::Whole);
    let listener = net.listen(at(2)).await.expect("listens");
    let (one, two) = open(&net, &*listener).await;
    (net, listener, one, two)
}

async fn open(net: &SimulatedStreams, listener: &dyn ByteListener) -> (ByteStream, ByteStream) {
    let one = net.connect(at(1), at(2)).await.expect("connects");
    let (two, _) = listener.accept().await.expect("accepts");
    (one, two)
}

/// All `end` reads until its stream ends or fails, and how.
async fn drained(end: &mut ByteStream) -> (usize, Option<ErrorKind>) {
    let mut read = 0;
    let mut buf = [0_u8; 300];
    loop {
        match end.read(&mut buf).await {
            Ok(0) => return (read, None),
            Ok(n) => read += n,
            Err(error) => return (read, Some(error.kind())),
        }
    }
}

#[tokio::test(start_paused = true)]
async fn bytes_are_acknowledged_one_transit_after_they_arrive() {
    let (net, _listener, mut one, _two) = connected().await;
    one.write_all(&[0; 700]).await.expect("writes");
    assert_eq!(net.unacknowledged(at(1), at(2)), 700);
    sleep(TRANSIT * 2 - Duration::from_millis(1)).await;
    assert_eq!(net.unacknowledged(at(1), at(2)), 700, "arrived, its answer on its way");
    sleep(Duration::from_millis(1)).await;
    assert_eq!(net.unacknowledged(at(1), at(2)), 0);
    assert_eq!(net.unacknowledged(at(2), at(1)), 0, "the other way wrote nothing");
}

/// What had arrived is read, then the error; what had not is lost, and counted.
#[tokio::test(start_paused = true)]
async fn a_live_receiver_reads_all_that_arrived_before_a_reset() {
    let (net, _listener, mut one, mut two) = connected().await;
    one.write_all(&[0; 1_000]).await.expect("writes");
    sleep(TRANSIT * 2).await;
    one.write_all(&[0; 700]).await.expect("writes");
    net.reset(at(1), at(2));
    assert_eq!(net.unacknowledged(at(1), at(2)), 700, "readable after the failure");
    assert_eq!(drained(&mut two).await, (1_000, Some(ErrorKind::ConnectionReset)));
    assert_eq!(drained(&mut one).await, (0, Some(ErrorKind::ConnectionReset)));
    assert_eq!(net.in_flight(), 0);
}

/// The acknowledgement was lost, not the bytes: they count, and are read.
#[tokio::test(start_paused = true)]
async fn a_reset_may_count_bytes_the_receiver_has() {
    let (net, _listener, mut one, mut two) = connected().await;
    one.write_all(&[0; 700]).await.expect("writes");
    sleep(TRANSIT).await;
    net.reset(at(1), at(2));
    assert_eq!(net.unacknowledged(at(1), at(2)), 700);
    assert_eq!(drained(&mut two).await.0, 700);
}

/// A process killed on bytes its kernel acknowledged: they are gone, and the
/// count says nothing of them.
#[tokio::test(start_paused = true)]
async fn what_a_dead_reader_had_not_read_is_lost_and_not_counted() {
    let (net, _listener, mut one, mut two) = connected().await;
    two.write_all(&[0; 400]).await.expect("writes");
    one.write_all(&[0; 1_000]).await.expect("writes");
    sleep(TRANSIT * 2).await;
    drop(two);
    assert_eq!(net.unacknowledged(at(1), at(2)), 0);
    let end = drained(&mut one).await;
    assert_eq!(end, (400, Some(ErrorKind::ConnectionReset)), "what it had said is read");
    assert_eq!(one.write(&[0]).await.expect_err("closed").kind(), ErrorKind::BrokenPipe);
}

#[tokio::test(start_paused = true)]
async fn silence_ends_a_connection_only_for_who_waits_on_an_acknowledgement() {
    let net = SimulatedStreams::new(TRANSIT);
    net.unacknowledged_within(Duration::from_millis(500));
    let listener = net.listen(at(2)).await.expect("listens");
    let (mut one, mut two) = open(&net, &*listener).await;
    one.write_all(&[0; 100]).await.expect("writes");
    assert!(two.read(&mut [0; 100]).await.expect("reads") > 0);
    sleep(Duration::from_secs(5)).await;
    one.write_all(&[0; 100]).await.expect("an acknowledged connection stays");
    sleep(TRANSIT * 2).await;

    net.stall(at(1), at(2));
    sleep(Duration::from_secs(5)).await;
    let asked = Instant::now();
    one.write_all(&[0; 700]).await.expect("the kernel takes it");
    assert_eq!(drained(&mut one).await, (0, Some(ErrorKind::TimedOut)));
    assert_eq!(asked.elapsed(), Duration::from_millis(500));
    assert_eq!(one.write(&[0]).await.expect_err("dead").kind(), ErrorKind::TimedOut);
    assert_eq!(net.unacknowledged(at(1), at(2)), 700);
    let told = timeout(Duration::from_secs(60), drained(&mut two)).await;
    assert!(told.is_err(), "the other end wrote nothing, so it learns nothing");
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_reads_nothing_ends_a_connection_whose_window_is_full() {
    let net = SimulatedStreams::new(TRANSIT);
    net.unacknowledged_within(Duration::from_millis(500));
    let listener = net.listen(at(2)).await.expect("listens");
    let (mut one, _two) = open(&net, &*listener).await;
    let failed = one.write_all(&vec![0; 70_000]).await.expect_err("no room is made");
    assert_eq!(failed.kind(), ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn a_slow_reader_keeps_a_connection_whose_window_is_full() {
    let net = SimulatedStreams::new(TRANSIT);
    net.unacknowledged_within(Duration::from_millis(500));
    net.cut(Cutting::Whole);
    let listener = net.listen(at(2)).await.expect("listens");
    let (mut one, mut two) = open(&net, &*listener).await;
    let writes = tokio::spawn(async move { one.write_all(&vec![0; 80_000]).await.is_ok() });
    let mut read = 0;
    while read < 80_000 {
        sleep(Duration::from_millis(400)).await;
        read += two.read(&mut vec![0; 8_000]).await.expect("reads");
    }
    assert!(writes.await.expect("ends"));
}

#[tokio::test(start_paused = true)]
async fn a_delayed_pair_keeps_its_bytes_in_order() {
    let (net, _listener, mut one, mut two) = connected().await;
    let asked = Instant::now();
    net.delay(at(1), at(2), Duration::from_millis(200));
    one.write_all(b"slow").await.expect("writes");
    net.delay(at(1), at(2), Duration::from_millis(1));
    one.write_all(b" then fast").await.expect("writes");
    let mut read = [0; 14];
    two.read_exact(&mut read).await.expect("reads");
    assert_eq!(&read, b"slow then fast");
    assert_eq!(asked.elapsed(), Duration::from_millis(200));
    net.delay(at(1), at(3), Duration::from_millis(50));
    let _three = net.listen(at(3)).await.expect("listens");
    let asked = Instant::now();
    net.connect(at(1), at(3)).await.expect("connects");
    assert_eq!(asked.elapsed(), Duration::from_millis(100), "a later connection is delayed too");
}

/// Two nodes serve one address: a dial reaches the one the picker names, and
/// where it is gone, a refusal.
#[tokio::test(start_paused = true)]
async fn a_shared_address_answers_by_the_member_its_picker_names() {
    let net = SimulatedStreams::new(TRANSIT);
    let holder = Arc::new(AtomicUsize::new(0));
    let holds = holder.clone();
    net.share_address(at(2), Arc::new(move |_| holds.load(Ordering::Relaxed)));
    let first = net.listen(at(2)).await.expect("listens");
    let second = net.listen(at(2)).await.expect("a second member joins");
    let _one = open(&net, &*first).await;
    drop(first);
    let refused = net.connect(at(1), at(2)).await.err().expect("its holder is gone");
    assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
    holder.store(1, Ordering::Relaxed);
    let _two = open(&net, &*second).await;
    let _back = net.listen(at(2)).await.expect("takes the place left");
}
