//! The metrics and operator addresses of a runner that takes them before its
//! bind, on real loopback sockets: one it cannot listen at refuses the start,
//! and no other process takes one while the worker starts. A runner that does
//! not take them starts without the servers.

use std::future::Future;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::B2buaCore;
use b2bua_runner_kit::{ConfigCheck, RunnerBase, RunnerEnv};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

const IP: &str = "127.0.97.1";

fn held() -> TcpListener {
    TcpListener::bind(format!("{IP}:0")).expect("a port")
}

/// An address of [`IP`] no socket holds.
fn free() -> SocketAddr {
    held().local_addr().expect("its address")
}

/// A standalone worker's environment, its metrics at `metrics` and its
/// operator routes at `admin`.
fn env(metrics: &str, admin: &str) -> RunnerEnv {
    let stated = |variable: &str| match variable {
        "B2BUA_LISTEN" => Some(format!("{IP}:0")),
        "B2BUA_ADVERTISE" => Some("192.0.2.10:5060".to_string()),
        "B2BUA_MODE" => Some("standalone".to_string()),
        "B2BUA_METRICS" => Some(metrics.to_string()),
        "B2BUA_ADMIN" => Some(admin.to_string()),
        _ => None,
    };
    RunnerEnv::from_lookup(stated).expect("the environment reads")
}

fn refusal(metrics: &str, admin: &str) -> Option<String> {
    env(metrics, admin).probe_listeners().err()
}

/// `env` bound and its core spawned, no call expected.
async fn worker(env: RunnerEnv) -> (RunnerBase, Arc<B2buaCore>) {
    let base = env.bind("probe-listeners").await.expect("bound");
    let engine = ScriptedDecisionEngine::builder()
        .fallback(|_| -> NewCallResponse { panic!("no call is placed") });
    let deps = base.deps(Arc::new(engine.build()), None).await;
    let core = base.spawn(deps, Vec::new(), ConfigCheck::new()).expect("spawned");
    (base, core)
}

async fn soon<T>(what: &str, done: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), done).await.unwrap_or_else(|_| panic!("{what}"))
}

/// The first line of the answer to `GET path` at `address`, read until the
/// server closes the connection.
async fn answer(address: SocketAddr, path: &str) -> String {
    let asked = async {
        let mut client = TcpStream::connect(address).await.expect("accepted");
        let request = format!("GET {path} HTTP/1.1\r\nHost: probe\r\n\r\n");
        client.write_all(request.as_bytes()).await.expect("sent");
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.expect("read");
        answer.lines().next().unwrap_or_default().to_string()
    };
    soon("an answer", asked).await
}

#[test]
fn an_address_another_process_listens_at_refuses_the_start_naming_its_variable() {
    let other = held();
    let taken = other.local_addr().expect("its address");
    let why = format!("cannot listen at {taken}: Address already in use (os error 98)");
    let (at, any) = (taken.to_string(), format!("{IP}:0"));
    assert_eq!(refusal(&at, &any), Some(format!("B2BUA_METRICS: {why}")));
    assert_eq!(refusal(&any, &at), Some(format!("B2BUA_ADMIN: {why}")));
    let every = format!("0.0.0.0:{}", taken.port());
    let of_every = refusal(&every, &any).expect("taken on one address of the host");
    assert!(of_every.starts_with(&format!("B2BUA_METRICS: cannot listen at {every}: ")));
}

#[test]
fn an_address_not_of_this_host_refuses_the_start_with_the_systems_reason() {
    let refused = refusal("192.0.2.1:9091", &format!("{IP}:0"));
    let why = "cannot listen at 192.0.2.1:9091: Cannot assign requested address (os error 99)";
    assert_eq!(refused, Some(format!("B2BUA_METRICS: {why}")));
}

#[test]
fn one_address_stated_for_both_refuses_the_start() {
    let one = free().to_string();
    let refused = refusal(&one, &one).expect("one listener an address");
    assert!(refused.starts_with("B2BUA_ADMIN: cannot listen at "), "{refused}");
}

/// The addresses are the worker's from before its bind: no other process
/// listens there meanwhile, and the servers answer at them. Each server closes
/// its connection first, so the addresses are in TIME_WAIT at the next start,
/// which takes them: a socket without `SO_REUSEADDR` does not.
#[tokio::test]
async fn the_addresses_are_held_through_the_start_and_taken_again_right_after_a_stop() {
    let (metrics, admin) = (free(), free());
    let env = || env(&metrics.to_string(), &admin.to_string());
    let listeners = env().probe_listeners().unwrap_or_else(|refusal| panic!("{refusal}"));
    for at in [metrics, admin] {
        let other = TcpListener::bind(at).map_err(|e| e.kind());
        assert_eq!(other.err(), Some(ErrorKind::AddrInUse), "{at} while the worker starts");
    }
    let (base, core) = worker(env()).await;
    let served = base.spawn_probe_server_on(listeners, &core, None, None).await;
    let (probe, operator) = served.unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!((probe.addr(), operator.addr()), (metrics, admin));
    assert_eq!(answer(metrics, "/healthz").await, "HTTP/1.1 200 OK");
    assert_eq!(answer(admin, "/admin/calls").await, "HTTP/1.1 200 OK");
    assert_eq!(answer(metrics, "/admin/calls").await, "HTTP/1.1 404 Not Found");

    drop((probe, operator));
    let restarted = async {
        loop {
            match env().probe_listeners() {
                Ok(listeners) => return listeners,
                Err(_) => tokio::task::yield_now().await,
            }
        }
    };
    drop(soon("a start right after the stop", restarted).await);
    for at in [metrics, admin] {
        let plain = TcpSocket::new_v4().expect("a socket").bind(at).map_err(|e| e.kind());
        assert_eq!(plain, Err(ErrorKind::AddrInUse), "{at} is in TIME_WAIT");
    }
}

#[tokio::test]
async fn port_0_serves_each_at_a_port_of_the_systems_choice() {
    let any = format!("{IP}:0");
    let env = env(&any, &any);
    let listeners = env.probe_listeners().unwrap_or_else(|refusal| panic!("{refusal}"));
    let (base, core) = worker(env).await;
    let served = base.spawn_probe_server_on(listeners, &core, None, None).await;
    let (probe, operator) = served.unwrap_or_else(|refusal| panic!("{refusal}"));
    assert_eq!(answer(probe.addr(), "/healthz").await, "HTTP/1.1 200 OK");
    assert_eq!(answer(operator.addr(), "/admin/calls").await, "HTTP/1.1 200 OK");
}

/// What the runner serves its calls with fails and comes back, then the worker
/// drains.
#[tokio::test]
async fn a_node_reads_not_ready_while_what_it_serves_with_does_not_serve() {
    let any = format!("{IP}:0");
    let env = env(&any, &any);
    let serving = Arc::new(AtomicBool::new(true));
    let reads = serving.clone();
    let listeners = env.probe_listeners().unwrap_or_else(|refusal| panic!("{refusal}"));
    let listeners = listeners.ready_while(Arc::new(move || reads.load(Ordering::SeqCst)));
    let (base, core) = worker(env).await;
    let served = base.spawn_probe_server_on(listeners, &core, None, None).await;
    let (probe, _operator) = served.unwrap_or_else(|refusal| panic!("{refusal}"));
    let at = probe.addr();
    soon("the worker is ready", async {
        while answer(at, "/ready").await != "HTTP/1.1 200 OK" {
            tokio::task::yield_now().await;
        }
    })
    .await;
    serving.store(false, Ordering::SeqCst);
    assert_eq!(answer(at, "/ready").await, "HTTP/1.1 503 Service Unavailable");
    assert_eq!(answer(at, "/healthz").await, "HTTP/1.1 200 OK");
    serving.store(true, Ordering::SeqCst);
    assert_eq!(answer(at, "/ready").await, "HTTP/1.1 200 OK");
}

#[tokio::test]
async fn a_runner_that_takes_no_listener_starts_without_the_servers_it_cannot_bind() {
    let (metrics, admin) = (held(), held());
    let at = |held: &TcpListener| held.local_addr().expect("its address").to_string();
    let (base, core) = worker(env(&at(&metrics), &at(&admin))).await;
    let servers = base.spawn_probe_server(&core, None, None).await;
    assert!(servers.probe.is_none() && servers.admin.is_none());
}
