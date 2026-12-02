//! The listener on the real HTTP transport, on the loopback, real clock: a
//! request written byte for byte as the relay writes its callback is
//! answered `200` with an empty body, and the transport's peer address is
//! what the source check reads. The relay's control channel stays on the
//! simulated fabric; each exchange is awaited 10 s at most and takes a few
//! milliseconds.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::time::Duration;

use b2bua::anchor::{notice_channel, NoticeInbox};
use http_net::{RealHttpNetwork, Refusal, ServerLimits};
use media_relay_rtpengine::{NoticeCounters, NoticeListener, NoticeSettings};
use rtpengine_ng::callback;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::notices::{longest_session, teardown, PATH};
use crate::relay::{Bench, UNKNOWN};

const SESSION: &str = "w1|5d2e@host.example.org|71aa#m3n4b5v6";

const LOOPBACK: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

/// The relay's request for `session` to `listener`, head and body, as the
/// relay writes it: CRLF line ends, no `User-Agent`, no `Connection`.
fn request(listener: SocketAddr, session: &str) -> Vec<u8> {
    let body = teardown(session);
    let head = format!(
        "POST {PATH} HTTP/1.1\r\nHost: {listener}\r\nAccept: */*\r\nContent-type: text/xml\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    [head.into_bytes(), body].concat()
}

/// The answer's head and body `listener` gives `request`, read until the
/// connection closes or the head and its empty body are in.
async fn exchange(listener: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(listener).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut answer = Vec::new();
    let mut buf = [0u8; 1024];
    while !answer.ends_with(b"\r\n\r\n") {
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf)).await;
        let n = read.expect("an answer within 10 s").unwrap();
        assert_ne!(n, 0, "closed before the answer's head: {answer:?}");
        answer.extend_from_slice(buf.get(..n).unwrap());
    }
    String::from_utf8(answer).unwrap()
}

async fn served(bench: &Bench, source: IpAddr) -> (NoticeListener, b2bua::anchor::NoticeInbox) {
    let (sender, inbox) = notice_channel(NonZeroUsize::new(16).unwrap());
    let settings = NoticeSettings::new(SocketAddr::new(LOOPBACK, 0), PATH, source);
    let http = RealHttpNetwork::new();
    let listener = NoticeListener::start(bench.port.clone(), settings, &http, sender).await;
    (listener.unwrap(), inbox)
}

fn assert_empty_200(answer: &str) {
    let mut lines = answer.split("\r\n");
    assert_eq!(lines.next(), Some("HTTP/1.1 200 OK"), "{answer}");
    let head: Vec<String> = lines.map(str::to_ascii_lowercase).collect();
    assert!(head.iter().any(|line| line == "content-length: 0"), "{answer}");
}

#[tokio::test]
async fn the_relays_request_from_a_listed_address_is_answered_empty_and_confirmed() {
    let bench = Bench::new().await;
    let (listener, _inbox) = served(&bench, LOOPBACK).await;
    let at = listener.local_addr();
    assert_empty_200(&exchange(at, &request(at, SESSION)).await);
    let query = bench.next().await;
    assert_eq!(query.text("call-id").as_deref(), Some(SESSION));
    bench.reply(&query, UNKNOWN).await;
    for _ in 0..1_000 {
        if listener.counters().confirmed == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let expected = NoticeCounters { queued: 1, confirmed: 1, ..NoticeCounters::default() };
    assert_eq!(listener.counters(), expected);
}

/// What `stream` reads until its peer closes it, `None` when it is still
/// open after `wait`.
async fn read_to_close(stream: &mut TcpStream, wait: Duration) -> Option<Vec<u8>> {
    let mut read = Vec::new();
    let mut buf = [0u8; 1024];
    let ended = tokio::time::timeout(wait, async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => read.extend_from_slice(buf.get(..n).unwrap()),
            }
        }
    });
    ended.await.ok().map(|()| read)
}

/// The listener's counters once `done` holds of them, or after 1 s.
async fn counted(
    listener: &NoticeListener,
    done: impl Fn(&NoticeCounters) -> bool,
) -> NoticeCounters {
    for _ in 0..200 {
        if done(&listener.counters()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    listener.counters()
}

#[tokio::test]
async fn a_connection_from_an_address_not_listed_is_closed_at_accept_unanswered_and_unasked() {
    let bench = Bench::new().await;
    let (listener, _inbox) = served(&bench, IpAddr::from([192, 0, 2, 99])).await;
    let at = listener.local_addr();
    let mut stream = TcpStream::connect(at).await.unwrap();
    let _ = stream.write_all(&request(at, SESSION)).await;
    let read = read_to_close(&mut stream, Duration::from_millis(500)).await;
    assert_eq!(read, Some(Vec::new()), "closed with no byte answered");
    let counters = counted(&listener, |c| c.transport_refused(Refusal::Unadmitted) == 1).await;
    assert_eq!(counters.transport_refused(Refusal::Unadmitted), 1, "{counters:?}");
    assert_eq!(NoticeCounters { transport: [0; 7], ..counters }, NoticeCounters::default());
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(bench.drained().is_empty(), "no query sent");
}

/// The listener at loopback held to `limits`, its callbacks from the
/// loopback.
async fn limited(bench: &Bench, limits: ServerLimits) -> (NoticeListener, NoticeInbox) {
    let (sender, inbox) = notice_channel(NonZeroUsize::new(16).unwrap());
    let settings = NoticeSettings { limits, ..NoticeSettings::new(at_loopback(), PATH, LOOPBACK) };
    let http = RealHttpNetwork::new();
    let listener = NoticeListener::start(bench.port.clone(), settings, &http, sender).await;
    (listener.unwrap(), inbox)
}

#[tokio::test]
async fn the_settings_cap_closes_a_connection_past_it_at_accept_and_their_bound_answers_413() {
    let bench = Bench::new().await;
    let long = Some(Duration::from_secs(10));
    let cap = ServerLimits {
        idle: long,
        head: long,
        max_connections: NonZeroUsize::new(2),
        ..NoticeSettings::LIMITS
    };
    let (listener, _inbox) = limited(&bench, cap).await;
    let at = listener.local_addr();
    let _first = TcpStream::connect(at).await.unwrap();
    let _second = TcpStream::connect(at).await.unwrap();
    let mut over = TcpStream::connect(at).await.unwrap();
    let wait = Duration::from_millis(600);
    assert_eq!(read_to_close(&mut over, wait).await, Some(Vec::new()), "past the cap");
    let counters = counted(&listener, |c| c.transport_refused(Refusal::OverCap) == 1).await;
    assert_eq!(counters.transport_refused(Refusal::OverCap), 1, "{counters:?}");
    drop(_first);
    let mut large = None;
    for _ in 0..100 {
        let mut next = TcpStream::connect(at).await.unwrap();
        let past = callback::MAX_BODY + 1;
        let head = format!("POST {PATH} HTTP/1.1\r\nHost: a\r\nContent-Length: {past}\r\n\r\n");
        let _ = next.write_all(head.as_bytes()).await;
        let read = read_to_close(&mut next, wait).await.unwrap_or_default();
        if !read.is_empty() {
            large = Some(read);
            break;
        }
    }
    let read = large.unwrap_or_default();
    assert!(read.starts_with(b"HTTP/1.1 413"), "{}", String::from_utf8_lossy(&read));
}

#[tokio::test]
async fn the_settings_idle_and_head_deadlines_close_a_silent_connection_and_an_unfinished_head() {
    let bench = Bench::new().await;
    let short = Some(Duration::from_millis(100));
    let deadlines = ServerLimits { head: short, idle: short, ..NoticeSettings::LIMITS };
    let (listener, _inbox) = limited(&bench, deadlines).await;
    let at = listener.local_addr();
    let mut silent = TcpStream::connect(at).await.unwrap();
    let mut begun = TcpStream::connect(at).await.unwrap();
    begun.write_all(b"POST /RPC2 HTTP/1.1\r\nHost: a\r\n").await.unwrap();
    let wait = Duration::from_millis(600);
    assert_eq!(read_to_close(&mut silent, wait).await, Some(Vec::new()), "idle");
    assert_eq!(read_to_close(&mut begun, wait).await, Some(Vec::new()), "a head unfinished");
    let refusals = [Refusal::Idle, Refusal::HeadDeadline];
    let all = |c: &NoticeCounters| refusals.iter().all(|r| c.transport_refused(*r) == 1);
    let counters = counted(&listener, all).await;
    assert!(all(&counters), "{counters:?}");
}

#[tokio::test]
async fn the_listener_new_settings_build_closes_the_ninth_connection_of_a_source_at_accept() {
    let bench = Bench::new().await;
    let (listener, _inbox) = served(&bench, LOOPBACK).await;
    let at = listener.local_addr();
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(TcpStream::connect(at).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut ninth = TcpStream::connect(at).await.unwrap();
    let wait = Duration::from_millis(500);
    assert_eq!(read_to_close(&mut ninth, wait).await, Some(Vec::new()), "the ninth closed");
    let counters = counted(&listener, |c| c.transport_refused(Refusal::OverCap) == 1).await;
    assert_eq!(counters.transport_refused(Refusal::OverCap), 1, "{counters:?}");
    for stream in &mut held {
        assert_eq!(read_to_close(stream, Duration::from_millis(10)).await, None, "held");
    }
}

#[tokio::test]
#[ignore = "slow lane: real clock >= 1 s"]
async fn the_listener_new_settings_build_closes_a_silent_connection_and_an_unfinished_body() {
    let bench = Bench::new().await;
    let (listener, _inbox) = served(&bench, LOOPBACK).await;
    let at = listener.local_addr();
    let started = std::time::Instant::now();
    let mut silent = TcpStream::connect(at).await.unwrap();
    let mut short = TcpStream::connect(at).await.unwrap();
    let body = teardown(SESSION);
    let head = format!("POST {PATH} HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n", body.len());
    let unfinished = [head.as_bytes(), body.get(..body.len() - 1).unwrap()].concat();
    short.write_all(&unfinished).await.unwrap();
    let wait = Duration::from_millis(1_500);
    assert_eq!(read_to_close(&mut silent, wait).await, Some(Vec::new()), "idle");
    assert_eq!(read_to_close(&mut short, wait).await, Some(Vec::new()), "a body one byte short");
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_millis(1_400), "within the 1 s deadlines: {elapsed:?}");
    let refusals = [Refusal::Idle, Refusal::BodyDeadline];
    let all = |c: &NoticeCounters| refusals.iter().all(|r| c.transport_refused(*r) == 1);
    let counters = counted(&listener, all).await;
    assert!(all(&counters), "{counters:?}");
    assert_eq!(counters.queued, 0, "nothing heard");
}

#[tokio::test]
async fn a_callback_is_answered_within_50_ms_while_the_confirmation_waits_on_an_unanswered_query() {
    let bench = Bench::new().await;
    let (listener, _inbox) = served(&bench, LOOPBACK).await;
    let at = listener.local_addr();
    assert_empty_200(&exchange(at, &request(at, SESSION)).await);
    let query = bench.next().await;
    assert_eq!(query.text("call-id").as_deref(), Some(SESSION));
    let second = request(at, "w1|9a@host.example.org|t2#k2");
    let started = std::time::Instant::now();
    let answered = tokio::time::timeout(Duration::from_millis(50), exchange(at, &second));
    let answer = answered.await.expect("answered within 50 ms");
    assert_empty_200(&answer);
    assert!(started.elapsed() < Duration::from_millis(50));
    assert_eq!(listener.counters().queued, 2, "both queued while the first is asked");
}

#[tokio::test]
async fn the_relays_callback_naming_the_longest_session_is_answered_over_the_transport_and_confirmed(
) {
    let bench = Bench::new().await;
    let (listener, _inbox) = served(&bench, LOOPBACK).await;
    let at = listener.local_addr();
    let session = longest_session();
    let written = request(at, &session);
    assert!(written.len() - teardown(&session).len() < 200, "a head under 200 bytes");
    assert_empty_200(&exchange(at, &written).await);
    let query = bench.next().await;
    assert_eq!(query.text("call-id").as_deref(), Some(session.as_str()));
    bench.reply(&query, UNKNOWN).await;
    let counters = counted(&listener, |c| c.confirmed == 1).await;
    let expected = NoticeCounters { queued: 1, confirmed: 1, ..NoticeCounters::default() };
    assert_eq!(counters, expected);
}

fn at_loopback() -> SocketAddr {
    SocketAddr::new(LOOPBACK, 0)
}
