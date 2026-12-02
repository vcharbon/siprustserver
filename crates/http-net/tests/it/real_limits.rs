//! The real server holds a service's connections to the limits it states
//! (`HttpService::limits`, `admits`): a peer it does not admit and a
//! connection past its cap closed at accept, a body past its bound
//! answered `413`, a head past its bound `431`, a head, a body or an idle
//! connection past its deadline closed, each reported to the service
//! (`HttpService::refused`); and the default limits hold a connection as
//! the transport always did. Raw TCP on loopback, the real clock, each
//! deadline 100 ms and each wait well under 1 s.

#![cfg(feature = "real")]

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use http_net::{
    HttpRequest, HttpResponse, HttpServerHandle, HttpService, HttpTransport, RealHttpNetwork,
    Refusal, ServerLimits,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

const DEADLINE: Duration = Duration::from_millis(100);

/// Answers `200`, admitting the peers of `admitted` (every one when empty),
/// counting what it handled, the connections it heard of and each refusal.
struct Counting {
    limits: ServerLimits,
    admitted: Vec<std::net::IpAddr>,
    handled: AtomicUsize,
    opened: AtomicUsize,
    refusals: Mutex<Vec<Refusal>>,
}

impl Counting {
    fn new(limits: ServerLimits) -> Arc<Self> {
        Self::admitting(limits, &[])
    }

    fn admitting(limits: ServerLimits, admitted: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            limits,
            admitted: admitted.iter().map(|ip| ip.parse().unwrap()).collect(),
            handled: AtomicUsize::new(0),
            opened: AtomicUsize::new(0),
            refusals: Mutex::new(Vec::new()),
        })
    }

    fn handled(&self) -> usize {
        self.handled.load(Ordering::SeqCst)
    }

    fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    fn refusals(&self) -> Vec<Refusal> {
        self.refusals.lock().unwrap().clone()
    }

    /// Its refusals once `n` are reported, or after 1 s.
    async fn refused_once(&self, n: usize) -> Vec<Refusal> {
        for _ in 0..200 {
            if self.refusals().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.refusals()
    }

    /// Its connections opened once `n` are, or after 1 s.
    async fn opened_once(&self, n: usize) -> usize {
        for _ in 0..200 {
            if self.opened() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.opened()
    }
}

#[async_trait]
impl HttpService for Counting {
    async fn handle(&self, _req: HttpRequest) -> HttpResponse {
        self.handled.fetch_add(1, Ordering::SeqCst);
        HttpResponse::status(200)
    }

    fn connection_opened(&self) {
        self.opened.fetch_add(1, Ordering::SeqCst);
    }

    fn limits(&self) -> ServerLimits {
        self.limits
    }

    fn admits(&self, peer: SocketAddr) -> bool {
        self.admitted.is_empty() || self.admitted.contains(&peer.ip())
    }

    fn refused(&self, refusal: Refusal) {
        self.refusals.lock().unwrap().push(refusal);
    }
}

async fn serving(service: Arc<Counting>) -> (Box<dyn HttpServerHandle>, SocketAddr) {
    let handle = RealHttpNetwork::new().serve("127.0.0.1:0".parse().unwrap(), service).await;
    let handle = handle.unwrap();
    let at = handle.local_addr();
    (handle, at)
}

async fn connect_from(ip: &str, to: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(format!("{ip}:0").parse().unwrap()).unwrap();
    socket.connect(to).await.unwrap()
}

/// What `stream` reads until its peer closes it, `None` when it is still
/// open after `wait`.
async fn read_to_close(stream: &mut TcpStream, wait: Duration) -> Option<Vec<u8>> {
    let mut read = Vec::new();
    let mut buf = [0u8; 4096];
    let ended = tokio::time::timeout(wait, async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => read.extend_from_slice(&buf[..n]),
            }
        }
    });
    ended.await.ok().map(|()| read)
}

fn limits() -> ServerLimits {
    ServerLimits::default()
}

const REQUEST: &[u8] = b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nab";

#[tokio::test]
async fn a_peer_the_service_does_not_admit_is_closed_at_accept_and_never_served() {
    let service = Counting::admitting(limits(), &["127.0.0.9"]);
    let (_handle, at) = serving(service.clone()).await;
    let mut foreign = connect_from("127.0.0.1", at).await;
    let _ = foreign.write_all(REQUEST).await;
    let read = read_to_close(&mut foreign, Duration::from_millis(500)).await;
    assert_eq!(read, Some(Vec::new()), "closed with no byte answered");
    assert_eq!(service.refused_once(1).await, [Refusal::Unadmitted]);
    assert_eq!((service.opened(), service.handled()), (0, 0));

    let mut listed = connect_from("127.0.0.9", at).await;
    listed.write_all(REQUEST).await.unwrap();
    let mut head = [0u8; 12];
    listed.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
    assert_eq!(service.handled(), 1);
}

#[tokio::test]
async fn a_connection_past_the_cap_is_closed_at_accept_and_one_closed_frees_its_place() {
    let cap = ServerLimits { max_connections: NonZeroUsize::new(2), ..limits() };
    let service = Counting::new(cap);
    let (_handle, at) = serving(service.clone()).await;
    let first = TcpStream::connect(at).await.unwrap();
    let _second = TcpStream::connect(at).await.unwrap();
    assert_eq!(service.opened_once(2).await, 2);
    let mut third = TcpStream::connect(at).await.unwrap();
    let read = read_to_close(&mut third, Duration::from_millis(500)).await;
    assert_eq!(read, Some(Vec::new()), "the third is closed with no byte answered");
    assert_eq!(service.refused_once(1).await, [Refusal::OverCap]);
    assert_eq!(service.opened(), 2);

    drop(first);
    let mut freed = None;
    for _ in 0..100 {
        let mut next = TcpStream::connect(at).await.unwrap();
        next.write_all(REQUEST).await.unwrap();
        let mut head = [0u8; 12];
        let answered = tokio::time::timeout(Duration::from_millis(50), next.read_exact(&mut head));
        if matches!(answered.await, Ok(Ok(_))) {
            freed = Some(head);
            break;
        }
    }
    assert_eq!(freed.as_ref().map(|h| &h[..]), Some(&b"HTTP/1.1 200"[..]), "a place freed");
}

#[tokio::test]
async fn a_declared_length_past_the_bound_is_answered_413_on_its_head() {
    let service = Counting::new(ServerLimits { max_body_bytes: 16, ..limits() });
    let (_handle, at) = serving(service.clone()).await;
    let mut stream = TcpStream::connect(at).await.unwrap();
    stream.write_all(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 17\r\n\r\n").await.unwrap();
    let read = read_to_close(&mut stream, Duration::from_millis(500)).await.unwrap_or_default();
    assert!(read.starts_with(b"HTTP/1.1 413"), "{}", String::from_utf8_lossy(&read));
    assert_eq!(service.refused_once(1).await, [Refusal::TooLarge]);
    assert_eq!(service.handled(), 0);
}

#[tokio::test]
async fn a_body_streamed_past_the_bound_is_cut_413() {
    let service = Counting::new(ServerLimits { max_body_bytes: 16, ..limits() });
    let (_handle, at) = serving(service.clone()).await;
    let mut stream = TcpStream::connect(at).await.unwrap();
    let chunked = b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\
                    10\r\n0123456789abcdef\r\n1\r\nz\r\n0\r\n\r\n";
    stream.write_all(chunked).await.unwrap();
    let read = read_to_close(&mut stream, Duration::from_millis(500)).await.unwrap_or_default();
    assert!(read.starts_with(b"HTTP/1.1 413"), "{}", String::from_utf8_lossy(&read));
    assert_eq!(service.refused_once(1).await, [Refusal::TooLarge]);
    assert_eq!(service.handled(), 0);
}

#[tokio::test]
async fn a_head_past_its_bound_is_answered_431() {
    let service = Counting::new(ServerLimits { max_head_bytes: Some(8_192), ..limits() });
    let (_handle, at) = serving(service.clone()).await;
    let mut stream = TcpStream::connect(at).await.unwrap();
    let long = "v".repeat(10_000);
    let head = format!("GET /x HTTP/1.1\r\nHost: a\r\nX-Long: {long}\r\n\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let read = read_to_close(&mut stream, Duration::from_millis(500)).await.unwrap_or_default();
    assert!(read.starts_with(b"HTTP/1.1 431"), "{}", String::from_utf8_lossy(&read));
    assert_eq!(service.refused_once(1).await, [Refusal::Malformed]);
    assert_eq!(service.handled(), 0);
}

#[tokio::test]
async fn a_head_begun_and_not_ended_by_its_deadline_is_closed() {
    let service = Counting::new(ServerLimits { head: Some(DEADLINE), ..limits() });
    let (_handle, at) = serving(service.clone()).await;
    let mut stream = TcpStream::connect(at).await.unwrap();
    stream.write_all(b"POST /x HTTP/1.1\r\nHost: a\r\n").await.unwrap();
    let read = read_to_close(&mut stream, Duration::from_millis(600)).await;
    assert_eq!(read, Some(Vec::new()), "closed with no answer");
    assert_eq!(service.refused_once(1).await, [Refusal::HeadDeadline]);
}

#[tokio::test]
async fn a_head_trickled_a_byte_at_a_time_is_closed_at_its_deadline_from_its_first_byte() {
    let service = Counting::new(ServerLimits { head: Some(DEADLINE), ..limits() });
    let (_handle, at) = serving(service.clone()).await;
    let stream = TcpStream::connect(at).await.unwrap();
    let (mut reading, mut writing) = stream.into_split();
    let first = std::time::Instant::now();
    let trickle = tokio::spawn(async move {
        for byte in b"POST /x HTTP/1.1\r\nHost: a\r\nX-Slow: ".iter().cycle().take(25) {
            if writing.write_all(&[*byte]).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    });
    let mut buf = [0u8; 64];
    let closed = tokio::time::timeout(Duration::from_millis(900), reading.read(&mut buf)).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))), "closed with no answer: {closed:?}");
    let after = first.elapsed();
    assert!(after < Duration::from_millis(250), "closed {after:?} after its first byte");
    assert_eq!(service.refused_once(1).await, [Refusal::HeadDeadline]);
    trickle.abort();
}

#[tokio::test]
async fn a_body_that_does_not_read_is_closed_and_reported_malformed() {
    let service = Counting::new(limits());
    let (_handle, at) = serving(service.clone()).await;
    let mut stream = TcpStream::connect(at).await.unwrap();
    let chunked =
        b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nab\r\n0\r\n\r\n";
    stream.write_all(chunked).await.unwrap();
    let read = read_to_close(&mut stream, Duration::from_millis(500)).await;
    assert!(read.is_some(), "closed");
    assert_eq!(service.refused_once(1).await, [Refusal::Malformed]);
    assert_eq!(service.handled(), 0);
}

#[tokio::test]
async fn a_body_not_ended_by_its_deadline_is_closed() {
    let service = Counting::new(ServerLimits { body: Some(DEADLINE), ..limits() });
    let (_handle, at) = serving(service.clone()).await;
    let mut stream = TcpStream::connect(at).await.unwrap();
    stream
        .write_all(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc")
        .await
        .unwrap();
    let read = read_to_close(&mut stream, Duration::from_millis(600)).await;
    assert_eq!(read, Some(Vec::new()), "closed with no answer");
    assert_eq!(service.refused_once(1).await, [Refusal::BodyDeadline]);
    assert_eq!(service.handled(), 0);
}

#[tokio::test]
async fn a_connection_silent_from_its_accept_or_after_an_answer_is_closed_at_its_idle_deadline() {
    let service = Counting::new(ServerLimits { idle: Some(DEADLINE), ..limits() });
    let (_handle, at) = serving(service.clone()).await;
    let mut silent = TcpStream::connect(at).await.unwrap();
    assert_eq!(read_to_close(&mut silent, Duration::from_millis(600)).await, Some(Vec::new()));
    assert_eq!(service.refused_once(1).await, [Refusal::Idle]);

    let mut kept = TcpStream::connect(at).await.unwrap();
    kept.write_all(REQUEST).await.unwrap();
    let read = read_to_close(&mut kept, Duration::from_millis(600)).await.unwrap_or_default();
    assert!(read.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&read));
    assert_eq!(service.refused_once(2).await, [Refusal::Idle, Refusal::Idle]);
}

#[tokio::test]
async fn the_default_limits_hold_a_silent_or_unfinished_connection_open() {
    let service = Counting::new(limits());
    let (_handle, at) = serving(service.clone()).await;
    let mut silent = TcpStream::connect(at).await.unwrap();
    let mut begun = TcpStream::connect(at).await.unwrap();
    begun.write_all(b"POST /x HTTP/1.1\r\nHost: a\r\n").await.unwrap();
    let wait = Duration::from_millis(300);
    assert_eq!(read_to_close(&mut silent, wait).await, None, "the silent one stays open");
    assert_eq!(read_to_close(&mut begun, wait).await, None, "the unfinished one stays open");
    assert!(service.refusals().is_empty());
}
