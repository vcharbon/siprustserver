//! The probe server's routes over a real socket.

use super::*;
use std::sync::atomic::{AtomicU8, Ordering};

use tokio::io::AsyncReadExt;

use crate::accept::Incoming;

fn routes(body: &'static str, ready: ReadyFn) -> ProbeRoutes {
    ProbeRoutes { metrics: Arc::new(move || body.to_string()), ready, fit: None }
}

fn operator(admin: AdminFn) -> AdminRoutes {
    AdminRoutes { operator: Some(admin), heap: None }
}
fn always(state: ProbeState) -> ReadyFn {
    Arc::new(move || state)
}

async fn get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    String::from_utf8_lossy(&resp).into_owned()
}

#[tokio::test]
async fn serves_metrics_body_from_the_closure() {
    let server = ProbeServer::start(
        "127.0.0.1:0".parse().unwrap(),
        routes("# TYPE demo counter\ndemo 1\n", always(ProbeState::Ready)),
    )
    .await
    .unwrap();
    let resp = get(server.addr(), "/metrics").await;
    assert!(resp.contains("200 OK"));
    assert!(resp.contains("# TYPE demo counter"));
}

#[tokio::test]
async fn healthz_without_a_liveness_is_always_ok() {
    let server = ProbeServer::start(
        "127.0.0.1:0".parse().unwrap(),
        routes("", always(ProbeState::Draining)),
    )
    .await
    .unwrap();
    // Liveness is process-up, independent of readiness — ok even while draining.
    assert!(get(server.addr(), "/healthz").await.contains("200 OK"));
}

#[tokio::test]
async fn healthz_follows_the_liveness_a_server_is_started_with() {
    let live = Arc::new(AtomicU8::new(1));
    let reads = live.clone();
    let server = ProbeServer::start_live(
        "127.0.0.1:0".parse().unwrap(),
        routes("", always(ProbeState::Ready)),
        Arc::new(move || reads.load(Ordering::SeqCst) == 1),
    )
    .await
    .unwrap();
    assert!(get(server.addr(), "/healthz").await.contains("200 OK"));
    live.store(0, Ordering::SeqCst);
    let r = get(server.addr(), "/healthz").await;
    assert!(r.contains("503") && r.contains("stalled"), "{r}");
    assert!(get(server.addr(), "/ready").await.contains("200 OK"), "readiness is apart");
}

#[tokio::test]
async fn readyz_reflects_the_three_states_on_both_path_names() {
    // A flip-able source: 0=NotReady, 1=Ready, 2=Draining.
    let st = Arc::new(AtomicU8::new(1));
    let st2 = st.clone();
    let ready: ReadyFn = Arc::new(move || match st2.load(Ordering::SeqCst) {
        1 => ProbeState::Ready,
        2 => ProbeState::Draining,
        _ => ProbeState::NotReady,
    });
    let server =
        ProbeServer::start("127.0.0.1:0".parse().unwrap(), routes("", ready)).await.unwrap();

    for path in ["/readyz", "/ready"] {
        st.store(1, Ordering::SeqCst);
        let r = get(server.addr(), path).await;
        assert!(r.contains("200 OK") && r.contains("ready"), "{path} ready: {r}");

        st.store(0, Ordering::SeqCst);
        let r = get(server.addr(), path).await;
        assert!(r.contains("503") && r.contains("not-ready"), "{path} not-ready: {r}");

        st.store(2, Ordering::SeqCst);
        let r = get(server.addr(), path).await;
        assert!(r.contains("503") && r.contains("draining"), "{path} draining: {r}");
    }
}

#[tokio::test]
async fn fitz_answers_the_fitness_and_names_the_reason_of_an_unfit_one() {
    let fit = Arc::new(AtomicU8::new(1));
    let reads = fit.clone();
    let routes = ProbeRoutes {
        fit: Some(Arc::new(move || match reads.load(Ordering::SeqCst) {
            1 => Fitness::Fit,
            _ => Fitness::Unfit("isolated"),
        })),
        ..routes("", always(ProbeState::Draining))
    };
    let server = ProbeServer::start("127.0.0.1:0".parse().unwrap(), routes).await.unwrap();
    let r = get(server.addr(), "/fitz").await;
    assert!(r.starts_with("HTTP/1.1 200") && r.ends_with("\r\n\r\nfit\n"), "fit: {r}");
    fit.store(0, Ordering::SeqCst);
    let r = get(server.addr(), "/fitz").await;
    assert!(r.starts_with("HTTP/1.1 503") && r.ends_with("unfit isolated\n"), "unfit: {r}");
}

#[tokio::test]
async fn fitz_is_not_found_on_a_server_given_no_fitness() {
    let server =
        ProbeServer::start("127.0.0.1:0".parse().unwrap(), routes("", always(ProbeState::Ready)))
            .await
            .unwrap();
    assert!(get(server.addr(), "/fitz").await.starts_with("HTTP/1.1 404"));
}

#[tokio::test]
async fn serve_on_runs_the_accept_loop_on_a_pre_bound_listener() {
    // The caller binds (and may retry-wait on) the listener itself; the
    // server only accepts on it — same routes, same behaviour.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server =
        ProbeServer::serve_on(listener, routes("pre-bound\n", always(ProbeState::Ready))).unwrap();
    assert!(get(server.addr(), "/metrics").await.contains("pre-bound"));
    assert!(get(server.addr(), "/healthz").await.contains("200 OK"));
}

async fn request(addr: std::net::SocketAddr, method: &str, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("{method} {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    String::from_utf8_lossy(&resp).into_owned()
}

/// The operator routes receive the method and the path, its query stripped,
/// and their replies are framed: a body with its length, a `204` with neither.
/// Any other path is `404`.
#[tokio::test]
async fn admin_routes_receive_the_method_and_path_and_their_replies_are_framed() {
    let admin: AdminFn = Arc::new(|method: &str, path: &str| match (method, path) {
        ("POST", "/admin/x") => Some(AdminReply::no_content()),
        ("GET", "/admin/x") => Some(AdminReply::json(200, r#"{"y":1}"#.into())),
        _ => None,
    });
    let server = AdminServer::start("127.0.0.1:0".parse().unwrap(), operator(admin)).await.unwrap();
    let post = request(server.addr(), "POST", "/admin/x").await;
    assert_eq!(post, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
    let get = request(server.addr(), "GET", "/admin/x?y=1").await;
    assert_eq!(
        get,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\
         Connection: close\r\n\r\n{\"y\":1}"
    );
    assert!(request(server.addr(), "DELETE", "/admin/x").await.contains("404 Not Found"));
    assert!(request(server.addr(), "GET", "/metrics").await.contains("404 Not Found"));
}

/// The operator server binds a loopback address only, and serves no listener
/// bound on another.
#[tokio::test]
async fn the_admin_server_refuses_an_address_that_is_not_loopback() {
    let admin: AdminFn = Arc::new(|_: &str, _: &str| Some(AdminReply::no_content()));
    for addr in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
        let refused = AdminServer::start(addr.parse().unwrap(), operator(admin.clone())).await;
        assert!(
            matches!(&refused, Err(e) if e.kind() == std::io::ErrorKind::InvalidInput),
            "{addr}: {:?}",
            refused.map(|s| s.addr())
        );
    }
    let on_every_address = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let refused = AdminServer::serve_std(on_every_address, operator(admin));
    assert!(matches!(&refused, Err(e) if e.kind() == std::io::ErrorKind::InvalidInput));
}

/// The probe server answers no operator route and no debug route.
#[tokio::test]
async fn admin_and_debug_paths_are_404_on_the_probe_server() {
    let server =
        ProbeServer::start("127.0.0.1:0".parse().unwrap(), routes("", always(ProbeState::Ready)))
            .await
            .unwrap();
    assert!(request(server.addr(), "POST", "/admin/cordon").await.contains("404 Not Found"));
    for path in ["/debug/flamegraph?seconds=1", "/debug/heap"] {
        let r = get(server.addr(), path).await;
        assert!(r.starts_with("HTTP/1.1 404 Not Found"), "{path}: {r}");
    }
}

/// The heap route of the operator server answers the runner's dump, and
/// `503` from a server given none; no other `/debug/` path is a route.
#[tokio::test]
async fn the_admin_server_serves_the_heap_route() {
    let heap: HeapDumpFn = Arc::new(|| Ok(b"heap-profile".to_vec()));
    let routes = AdminRoutes { operator: None, heap: Some(heap) };
    let server = AdminServer::start("127.0.0.1:0".parse().unwrap(), routes).await.unwrap();
    assert_eq!(
        get(server.addr(), "/debug/heap").await,
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 12\r\n\
         Connection: close\r\n\r\nheap-profile"
    );
    assert!(get(server.addr(), "/debug/nope").await.starts_with("HTTP/1.1 404"));
    assert!(request(server.addr(), "POST", "/admin/cordon").await.starts_with("HTTP/1.1 404"));

    let bare =
        AdminServer::start("127.0.0.1:0".parse().unwrap(), AdminRoutes::default()).await.unwrap();
    let r = get(bare.addr(), "/debug/heap").await;
    assert!(r.starts_with("HTTP/1.1 503") && r.contains("heap profiling unavailable"), "{r}");
}

/// The flamegraph route of the operator server answers an SVG.
#[cfg(feature = "flamegraph")]
#[tokio::test]
#[ignore = "slow lane: real clock >= 1 s"]
async fn the_admin_server_serves_the_flamegraph_route() {
    let server =
        AdminServer::start("127.0.0.1:0".parse().unwrap(), AdminRoutes::default()).await.unwrap();
    let r = get(server.addr(), "/debug/flamegraph?seconds=1").await;
    assert!(r.starts_with("HTTP/1.1 200 OK") && r.contains("image/svg+xml"), "{r}");
}

/// A build without the `flamegraph` feature answers the route `501`, naming
/// the feature, at once.
#[cfg(not(feature = "flamegraph"))]
#[tokio::test]
async fn the_flamegraph_route_is_501_without_the_feature() {
    let server =
        AdminServer::start("127.0.0.1:0".parse().unwrap(), AdminRoutes::default()).await.unwrap();
    let r = get(server.addr(), "/debug/flamegraph?seconds=1").await;
    assert!(
        r.starts_with("HTTP/1.1 501 Not Implemented") && r.contains("`flamegraph` feature"),
        "{r}"
    );
}

/// A listener variable reads an IP literal with its port, an IPv6 one with
/// or without brackets, and nothing else.
#[test]
fn a_listener_address_reads_both_families_with_and_without_brackets() {
    let read = |v: &str| parse_socket_addr(v);
    assert_eq!(read("192.0.2.1:9090"), Some("192.0.2.1:9090".parse().unwrap()));
    assert_eq!(read(" [2001:db8::1]:9090 "), Some("[2001:db8::1]:9090".parse().unwrap()));
    assert_eq!(read("2001:db8::1:9090"), Some("[2001:db8::1]:9090".parse().unwrap()));
    assert_eq!(read(":::9090"), Some("[::]:9090".parse().unwrap()));
    for refused in ["localhost:9090", "192.0.2.1", "192.0.2.1:", "2001:db8::1", "[::1]", ""] {
        assert_eq!(read(refused), None, "{refused:?}");
    }
}

#[tokio::test]
async fn unknown_path_is_404() {
    let server =
        ProbeServer::start("127.0.0.1:0".parse().unwrap(), routes("", always(ProbeState::Ready)))
            .await
            .unwrap();
    assert!(get(server.addr(), "/nope").await.contains("404 Not Found"));
}

#[tokio::test]
async fn fully_idle_connection_is_cut() {
    // A connection that sends nothing is dropped after the idle window; the
    // client observes EOF (read returns 0). Short window so the test is fast.
    let server = ProbeServer::start_with(
        "127.0.0.1:0".parse().unwrap(),
        routes("", always(ProbeState::Ready)),
        Duration::from_millis(150),
    )
    .await
    .unwrap();
    let mut s = TcpStream::connect(server.addr()).await.unwrap();
    // Send nothing. Within ~the idle window the server closes the connection.
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
        .await
        .expect("server should have cut the idle connection, not hung")
        .unwrap();
    assert_eq!(n, 0, "fully-idle connection should be closed (EOF)");
}

#[tokio::test]
async fn a_connection_that_sends_a_request_is_not_cut() {
    // The cut is "fully idle only": a real request completes even with a
    // tiny idle window, because the window only guards the wait for bytes.
    let server = ProbeServer::start_with(
        "127.0.0.1:0".parse().unwrap(),
        routes("ok-body\n", always(ProbeState::Ready)),
        Duration::from_millis(150),
    )
    .await
    .unwrap();
    assert!(get(server.addr(), "/metrics").await.contains("ok-body"));
}

/// `EMFILE`: the process is out of file descriptors.
const EMFILE: i32 = 24;

/// A listener whose first accepts fail as a process out of descriptors does.
struct Exhausted {
    listener: TcpListener,
    failures: std::sync::atomic::AtomicUsize,
}

impl Incoming for Exhausted {
    async fn accept(&self) -> std::io::Result<TcpStream> {
        let failing =
            self.failures.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        match failing {
            Ok(_) => Err(std::io::Error::from_raw_os_error(EMFILE)),
            Err(_) => Incoming::accept(&self.listener).await,
        }
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }
}

#[tokio::test]
async fn an_accept_error_does_not_stop_the_listener() {
    let listener = Exhausted {
        listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
        failures: std::sync::atomic::AtomicUsize::new(2),
    };
    let served =
        Served { routes: routes("", always(ProbeState::Ready)), live: None, metrics_on: None };
    let server = ProbeServer::serve(listener, served, IDLE_TIMEOUT).unwrap();
    // The first connection waits out the failing accepts and is served after them.
    let exchange = async {
        let mut s = TcpStream::connect(server.addr()).await?;
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").await?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await?;
        std::io::Result::Ok(String::from_utf8_lossy(&resp).into_owned())
    };
    let resp = tokio::time::timeout(Duration::from_secs(5), exchange).await;
    assert!(
        matches!(&resp, Ok(Ok(r)) if r.contains("200 OK")),
        "the listener stopped after accept failed: {resp:?}"
    );
}

/// A plain GET over a std socket, `None` when no answer comes within
/// `within`.
fn get_within(addr: std::net::SocketAddr, path: &str, within: Duration) -> Option<String> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(within)).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).ok()?;
    Some(String::from_utf8_lossy(&resp).into_owned())
}

/// The probes answer from the runtime the server runs on while the runtime
/// that renders `/metrics` runs nothing; `/metrics` answers once it runs.
/// Real threads and a real clock.
#[test]
fn the_probes_answer_while_the_metrics_runtime_runs_nothing() {
    let (built, control) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        built.send(runtime.handle().clone()).unwrap();
        runtime.block_on(std::future::pending::<()>());
    });
    let control = control.recv().unwrap();
    let main = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let routes = routes("demo 1\n", always(ProbeState::Ready));
    let live: LiveFn = Arc::new(|| true);
    let server =
        ProbeServer::serve_std_on(&control, main.handle().clone(), listener, routes, Some(live))
            .unwrap();
    let bound = Duration::from_millis(300);
    let healthz = get_within(server.addr(), "/healthz", bound);
    assert!(healthz.is_some_and(|r| r.contains("200 OK")), "/healthz answers");
    let ready = get_within(server.addr(), "/ready", bound);
    assert!(ready.is_some_and(|r| r.contains("200 OK")), "/ready answers");
    assert_eq!(get_within(server.addr(), "/metrics", bound), None, "nothing renders it");
    std::thread::spawn(move || main.block_on(std::future::pending::<()>()));
    let metrics = get_within(server.addr(), "/metrics", bound);
    assert!(metrics.is_some_and(|r| r.contains("demo 1")), "rendered once its runtime runs");
}

/// A `/metrics` whose rendering runtime runs nothing answers `503` once its
/// render bound passes, and the probes still answer meanwhile. Real threads
/// and a real clock, a 100 ms bound.
#[test]
fn a_metrics_render_past_its_bound_answers_503() {
    let (built, control) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        built.send(runtime.handle().clone()).unwrap();
        runtime.block_on(std::future::pending::<()>());
    });
    let control = control.recv().unwrap();
    let main = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let routes = routes("demo 1\n", always(ProbeState::Ready));
    let render = RenderOn { runtime: main.handle().clone(), bound: Duration::from_millis(100) };
    let server =
        ProbeServer::serve_std_rendering_on(&control, render, listener, routes, None).unwrap();
    let metrics = get_within(server.addr(), "/metrics", Duration::from_secs(2));
    assert!(
        metrics.as_deref().is_some_and(|r| r.contains("503") && r.contains("not rendered")),
        "answered past the bound: {metrics:?}"
    );
    let ready = get_within(server.addr(), "/ready", Duration::from_millis(300));
    assert!(ready.is_some_and(|r| r.contains("200 OK")), "/ready answers");
    drop(main);
}

/// A scraper takes a body as whole: a render that failed gives none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_metrics_render_that_panics_answers_503() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ready = always(ProbeState::Ready);
    let routes = ProbeRoutes { metrics: Arc::new(|| panic!("no body")), ..routes("", ready) };
    let on = Handle::current();
    let render = RenderOn { runtime: on.clone(), bound: Duration::from_secs(2) };
    let server = ProbeServer::serve_std_rendering_on(&on, render, listener, routes, None).unwrap();
    let addr = server.addr();
    let get = move || get_within(addr, "/metrics", Duration::from_secs(2));
    let metrics = tokio::task::spawn_blocking(get).await.unwrap();
    assert!(metrics.as_deref().is_some_and(|r| r.contains("503")), "{metrics:?}");
}
