//! The listener on the real HTTP transport, on the loopback, real clock: a
//! request written byte for byte as the relay writes its callback is
//! answered `200` with an empty body, and the transport's peer address is
//! what the source check reads. The relay's control channel stays on the
//! simulated fabric; each exchange is awaited 10 s at most and takes a few
//! milliseconds.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::time::Duration;

use b2bua::anchor::notice_channel;
use http_net::RealHttpNetwork;
use media_relay_rtpengine::{NoticeCounters, NoticeListener, NoticeSettings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::notices::{teardown, PATH};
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

#[tokio::test]
async fn the_relays_request_from_an_address_not_listed_is_answered_empty_and_dropped() {
    let bench = Bench::new().await;
    let (listener, _inbox) = served(&bench, IpAddr::from([192, 0, 2, 99])).await;
    let at = listener.local_addr();
    assert_empty_200(&exchange(at, &request(at, SESSION)).await);
    assert_eq!(listener.counters(), NoticeCounters { foreign: 1, ..NoticeCounters::default() });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(bench.drained().is_empty(), "no query sent");
}
