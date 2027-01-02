//! What the end of an owner, or its failing to start, costs; and that an owner
//! of its own thread is watched.

use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::task::Poll;
use std::time::Duration;

use media_relay_core::{Notice, SessionId, Side};
use poll_watchdog::{schedstat, Watchdog};
use sip_clock::testkit::advance_settled;
use sip_net::BindUdpOpts;
use sip_net_testkit::SimulatedSignalingNetwork;
use tokio::task::JoinHandle;

use super::*;
use crate::{AllocateFailure, RelayClosed};

const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
const FIRST_PORT: u16 = 30000;
const TWO: NonZeroUsize = NonZeroUsize::new(2).unwrap();

fn config() -> RelayConfig {
    RelayConfig::new(RELAY_IP, FIRST_PORT, 4, Duration::from_secs(30)).unwrap()
}

fn fabric() -> Arc<SimulatedSignalingNetwork> {
    Arc::new(SimulatedSignalingNetwork::new(1))
}

/// Two sessions, each with an owner of its own, one of which dies with no
/// command asked: the relay ends, and both are told.
#[tokio::test(start_paused = true)]
async fn an_owner_that_dies_ends_the_relay_and_each_session_is_told_gone() {
    let net = fabric();
    let tasks: Mutex<Vec<JoinHandle<()>>> = Mutex::default();
    let start = |task: OwnerRun| {
        tasks.lock().unwrap().push(tokio::spawn(task));
        Ok(Handle::current())
    };
    let Launched { control, handle, mut notices } = launch(net.clone(), config(), TWO, start);
    tokio::spawn(control.run());
    for id in [0, 1] {
        handle.open(SessionId(id), &format!("call-{id}"), Side::A).await.unwrap();
    }
    tasks.lock().unwrap()[1].abort();

    for id in [0, 1] {
        let gone = notices.recv().await.unwrap();
        assert_eq!(gone.notice, Notice::Gone { session: SessionId(id) });
        assert_eq!(gone.name.as_deref(), Some(format!("call-{id}").as_str()));
    }
    assert!(notices.recv().await.is_none(), "the relay is over");
    assert_eq!(handle.status().await, Err(RelayClosed));
    for port in FIRST_PORT..FIRST_PORT + 4 {
        let rebind = net.bind_udp(BindUdpOpts::new(SocketAddr::new(RELAY_IP, port), 8)).await;
        assert!(rebind.is_ok(), "port {port} is free on the network");
    }
}

/// The control task stalls while its one session stays silent over more
/// inactivity times than the owners' events have places: the owner leaves one
/// notice, the relay serves once the task goes on, and the next notice comes
/// an inactivity time after the last one due.
#[tokio::test(start_paused = true)]
async fn a_silent_session_leaves_a_stalled_control_task_one_notice() {
    let start = |task: OwnerRun| {
        tokio::spawn(task);
        Ok(Handle::current())
    };
    let Launched { control, handle, mut notices } = launch(fabric(), config(), TWO, start);
    let stalled = Arc::new(AtomicBool::new(false));
    let stalls = stalled.clone();
    tokio::spawn(async move {
        let mut serving = pin!(control.run());
        poll_fn(|cx| match stalls.load(Ordering::SeqCst) {
            true => Poll::Pending,
            false => serving.as_mut().poll(cx),
        })
        .await;
    });
    handle.open(SessionId(1), "call-1", Side::A).await.unwrap();

    stalled.store(true, Ordering::SeqCst);
    for _ in 0..20 {
        advance_settled(Duration::from_secs(30)).await;
    }
    stalled.store(false, Ordering::SeqCst);
    assert_eq!(handle.status().await.unwrap().counters.sessions, 1, "the relay serves");
    let silent = Notice::Inactive { session: SessionId(1), idle_since: Duration::ZERO };
    assert_eq!(notices.try_recv().map(|notice| notice.notice), Ok(silent));
    assert!(notices.try_recv().is_err(), "one notice waited");
    advance_settled(Duration::from_secs(30)).await;
    assert_eq!(notices.try_recv().map(|notice| notice.notice), Ok(silent));
    handle.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_owner_that_does_not_start_is_told_at_the_first_command() {
    let refuse = |_: OwnerRun| Err(io::Error::from(io::ErrorKind::OutOfMemory));
    let Launched { control, handle, mut notices } = launch(fabric(), config(), TWO, refuse);
    tokio::spawn(control.run());
    let refused = handle.allocate(SessionId(1), Side::A).await;
    assert!(matches!(refused, Err(AllocateFailure::Closed(RelayClosed))), "{refused:?}");
    assert!(notices.recv().await.is_none(), "no session was held");
}

/// The one owner the system refuses is named, of how many, and why.
#[tokio::test(start_paused = true)]
async fn an_owner_that_does_not_start_is_logged_with_the_systems_error() {
    let (_guard, log) = observe_testkit::test_buffer();
    let mut asked = 0;
    let second = |_: OwnerRun| {
        asked += 1;
        if asked == 2 {
            Err(io::Error::other("no thread is left"))
        } else {
            Ok(Handle::current())
        }
    };
    let _launched = launch(fabric(), config(), TWO, second);
    let logged = log.matching("a media owner did not start");
    let fields = |of: &str| {
        let value = |event: &observe_testkit::CapturedEvent| {
            event.fields.iter().find(|(name, _)| name == of).map(|(_, value)| value.clone())
        };
        logged.iter().map(value).collect::<Vec<_>>()
    };
    assert_eq!(logged.iter().map(|event| event.level.as_str()).collect::<Vec<_>>(), ["ERROR"]);
    assert_eq!(fields("owner"), [Some("1".to_owned())]);
    assert_eq!(fields("owners"), [Some("2".to_owned())]);
    assert_eq!(fields("error"), [Some("no thread is left".to_owned())]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_of_its_own_thread_is_read_by_the_processes_watchdog() {
    let (_serving, served) = tokio::sync::oneshot::channel::<()>();
    let runtime = hosting::start(Box::pin(async {
        let _ = served.await;
    }));
    let thread = runtime.unwrap().spawn(async { schedstat::own_tid().unwrap() }).await.unwrap();
    assert_ne!(thread, schedstat::own_tid().unwrap());
    assert!(Watchdog::process().registered_threads().contains(&thread));
}

/// An owner on a thread of its own ends, by a panic when `panics`: the relay
/// ends, each session is told gone and the host's ports are free.
async fn an_owners_own_thread_dies(panics: bool, last: u8) {
    let ip = IpAddr::V4(Ipv4Addr::new(127, 78, 0, last));
    let config = RelayConfig::new(ip, FIRST_PORT, 4, Duration::from_secs(30)).unwrap();
    let mut kills = Vec::new();
    let start = |task: OwnerRun| {
        let (kill, killed) = tokio::sync::oneshot::channel::<()>();
        kills.push(kill);
        hosting::start(async move {
            tokio::select! {
                () = task => {}
                _ = killed => assert!(!panics, "made to panic"),
            }
        })
    };
    let net = Arc::new(crate::MediaSockets);
    let Launched { control, handle, mut notices } = launch(net.clone(), config, TWO, start);
    tokio::spawn(control.run());
    for id in [0, 1] {
        handle.open(SessionId(id), &format!("call-{id}"), Side::A).await.unwrap();
    }
    kills.remove(1).send(()).unwrap();

    for id in [0, 1] {
        let gone = tokio::time::timeout(Duration::from_secs(3), notices.recv()).await.unwrap();
        assert_eq!(gone.unwrap().notice, Notice::Gone { session: SessionId(id) });
    }
    assert!(notices.recv().await.is_none(), "the relay is over");
    assert_eq!(handle.status().await, Err(RelayClosed));
    for port in FIRST_PORT..FIRST_PORT + 4 {
        let rebind = net.bind_udp(BindUdpOpts::new(SocketAddr::new(ip, port), 8)).await;
        assert!(rebind.is_ok(), "port {port} is free on the host");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_whose_own_thread_ends_ends_the_relay() {
    an_owners_own_thread_dies(false, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_that_panics_on_its_own_thread_ends_the_relay() {
    an_owners_own_thread_dies(true, 2).await;
}
