//! A `Securing` that holds its thread, which the contract forbids: the peer is given
//! up in time, its sockets pile up no further than the places, and a limit no
//! connection could be served under is refused with the listener.

use std::sync::{Condvar, PoisonError};

use super::*;

/// Holds the thread it is called on until told to go on.
#[derive(Default)]
pub struct Held(Arc<(Mutex<bool>, Condvar)>);

impl Held {
    fn holds(&self) -> Result<Secured, Insecure> {
        let (goes_on, told) = &*self.0;
        let waits = goes_on.lock().unwrap_or_else(PoisonError::into_inner);
        drop(told.wait_while(waits, |goes_on| !*goes_on));
        Err(Insecure::Unnamed)
    }
}

#[async_trait]
impl Securing for Held {
    async fn accept(&self, _: ByteStream, _: Ends) -> Result<Secured, Insecure> {
        self.holds()
    }

    async fn connect(&self, _: ByteStream, _: Ends, _: &PeerName) -> Result<Secured, Insecure> {
        self.holds()
    }

    fn expected(&self, address: SocketAddr) -> Vec<PeerName> {
        (address == at(5)).then(|| name("trunk")).into_iter().collect()
    }

    fn own_ends_at(&self) -> Option<Duration> {
        panic!("a fault while it is told")
    }
}

const IN_TIME: Duration = Duration::from_millis(100);

async fn until(is_so: impl Fn() -> bool) {
    let waits = async {
        while !is_so() {
            elapse(5).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), waits).await.expect("in time");
}

#[tokio::test]
async fn a_securing_that_holds_its_thread_is_given_up_in_time() {
    let apart = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let holds = Held::default();
    let goes_on = holds.0.clone();
    let limits = StreamLimits {
        secured_within: IN_TIME,
        max_securing: 2,
        max_securing_unknown: 2,
        ..StreamLimits::default()
    };
    let opts = BindStreamOpts::new(BindUdpOpts::new(at(SERVER), 512)).with_limits(limits);
    let mut opts = opts.secured_by(Arc::new(holds));
    opts.securing_on = Some(apart.handle().clone());
    let net = SimulatedSignalingNetwork::new(0);
    let listener = net.bind_stream(opts).await.expect("binds");
    let unreached = Arc::new(Mutex::new(0));
    let told = unreached.clone();
    listener.install_unreached_tap(Arc::new(move |_, _| *told.lock().unwrap() += 1));
    let _trunk = net.streams().listen(at(5)).await.expect("listens");
    let counts = || listener.stream_counters().expect("a stream endpoint");

    listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
    until(|| *unreached.lock().unwrap() == 1).await;

    let streams = net.streams();
    let connect = |last: u8| streams.connect(at(last), at(SERVER));
    let _held = (connect(7).await.expect("connects"), connect(8).await.expect("connects"));
    until(|| counts().insecure(Insecure::Slow) == 2).await;
    assert_eq!(counts().securing, 2, "their sockets are held, and so are their places");
    let _third = connect(9).await.expect("connects");
    until(|| counts().insecure(Insecure::Crowded) == 1).await;

    *goes_on.0.lock().unwrap() = true;
    goes_on.1.notify_all();
    until(|| counts().securing == 0).await;
    apart.shutdown_background();
}

type Shut = fn(&mut StreamLimits);

#[tokio::test(start_paused = true)]
async fn a_limit_that_serves_no_connection_is_refused_with_the_listener() {
    let net = SimulatedSignalingNetwork::new(0);
    let cases: [(Shut, &str); 12] = [
        (|limits| limits.refused.per_second = 0, "refused"),
        (|of| of.max_securing = 0, "max_securing is 0"),
        (|of| of.max_securing_unknown = 0, "max_securing_unknown is 0"),
        (|of| of.max_securing_dialled = 0, "max_securing_dialled is 0"),
        (|of| of.secured_within = Duration::ZERO, "secured_within is 0"),
        (|of| of.first_message_within = Duration::ZERO, "first_message_within is 0"),
        (|of| of.idle_within = Duration::ZERO, "idle_within is 0"),
        (|of| of.door.new_per_peer.burst = 0, "new_per_peer is 0"),
        (|of| of.dials.max = 0, "dials.max is 0"),
        (|of| of.dials.max_per_address = 0, "dials.max_per_address is 0"),
        (|of| of.dials.max_to_answer = 0, "dials.max_to_answer is 0"),
        (|of| of.max_securing = 128, "max_securing_unknown is past max_securing"),
    ];
    for (shut, why) in cases {
        let mut limits = StreamLimits::DEFAULT;
        shut(&mut limits);
        let opts = BindStreamOpts::new(BindUdpOpts::new(at(SERVER), 512)).with_limits(limits);
        let refused = net.bind_stream(opts).await.err().expect("refused");
        assert!(refused.message.contains(why), "{refused}");
    }
}

/// `Duration::MAX` is no deadline, both ways.
#[tokio::test(start_paused = true)]
async fn a_time_without_end_secures_peers_as_any_other() {
    let limits = StreamLimits {
        secured_within: Duration::MAX,
        connect_within: Duration::MAX,
        ..StreamLimits::default()
    };
    let guarded = Guarded::new(&[(5, "trunk")], limits).await;
    let trunk = guarded.net.streams().listen(at(5)).await.expect("listens");
    guarded.listener.send_to(message(1).as_bytes(), at(5)).await.expect("waits");
    let mut dialled = dialled(&*trunk).await;
    dialled.write_all(b"trunk\n").await.expect("writes");
    assert!(heard(&mut dialled).await.starts_with("MESSAGE "));
    let _alice = guarded.peer(7, &format!("alice\n{}", message(2))).await;
    assert_eq!(guarded.received().await.peer.expect("a peer").name, name("alice"));
}
