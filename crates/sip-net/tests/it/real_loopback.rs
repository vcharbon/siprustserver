//! Real impl over loopback UDP — the behaviours a paused clock can't model
//! (real sockets). Each test binds ephemeral
//! `127.0.0.1:0` sockets and talks between them.

use std::sync::Arc;
use std::time::Duration;

use sip_message::{CustomParser, SipMessage};
use sip_net::types::PreIngressAction;
use sip_net::{Arrival, BindUdpOpts, PreIngressHook, RealSignalingNetwork, SignalingNetwork};
use tokio::time::timeout;

fn loopback(queue_max: usize) -> BindUdpOpts {
    BindUdpOpts::new("127.0.0.1:0".parse().unwrap(), queue_max)
}

fn loopback_at(addr: &str) -> BindUdpOpts {
    BindUdpOpts::new(addr.parse().unwrap(), 64)
}

#[tokio::test]
async fn loopback_send_recv() {
    let net = RealSignalingNetwork::new();
    let a = net.bind_udp(loopback(64)).await.unwrap();
    let b = net.bind_udp(loopback(64)).await.unwrap();

    let before = tokio::time::Instant::now();
    a.send_to(b"hello over the wire", b.local_addr()).await.unwrap();

    let pkt = timeout(Duration::from_secs(2), b.recv())
        .await
        .expect("recv timed out")
        .expect("queue closed");
    let arrived = pkt.arrived.expect("a socket's datagram states its arrival");
    assert!(before <= arrived && arrived <= tokio::time::Instant::now());
    assert_eq!(pkt.raw, &b"hello over the wire"[..]);
    assert_eq!(pkt.parsed, None, "no hook made a parse");
    assert_eq!(pkt.src.ip(), a.local_addr().ip());
    assert_eq!(b.counters().enqueued, 1);
}

#[tokio::test]
async fn pre_ingress_reply_round_trips() {
    let net = RealSignalingNetwork::new();
    let hook: PreIngressHook = Arc::new(|arrival: &mut Arrival, src, _depth| {
        if arrival.raw() == b"PING" {
            PreIngressAction::Reply { datagram: b"PONG".to_vec(), to: src }
        } else {
            PreIngressAction::Accept
        }
    });
    let a = net.bind_udp(loopback(64)).await.unwrap();
    let b = net.bind_udp(loopback(64).with_pre_ingress(hook)).await.unwrap();

    a.send_to(b"PING", b.local_addr()).await.unwrap();

    let reply = timeout(Duration::from_secs(2), a.recv()).await.expect("reply timed out").unwrap();
    assert_eq!(reply.raw, &b"PONG"[..]);
    assert_eq!(b.counters().pre_ingress_replies, 1);
    assert_eq!(b.counters().enqueued, 0);
}

/// A pre-ingress hook that panics on one datagram costs the pump nothing:
/// that datagram is accepted and counted, and the next one is received.
#[tokio::test]
async fn a_panicking_pre_ingress_hook_keeps_the_pump_receiving() {
    let net = RealSignalingNetwork::new();
    let hook: PreIngressHook = Arc::new(|arrival: &mut Arrival, _src, _depth| {
        if arrival.raw() == b"PANIC" {
            panic!("probe: pre-ingress hook panic");
        }
        PreIngressAction::Accept
    });
    let a = net.bind_udp(loopback(64)).await.unwrap();
    let b = net.bind_udp(loopback(64).with_pre_ingress(hook)).await.unwrap();

    a.send_to(b"PANIC", b.local_addr()).await.unwrap();
    a.send_to(b"after the panic", b.local_addr()).await.unwrap();

    let first = timeout(Duration::from_secs(2), b.recv()).await.expect("recv timed out");
    assert_eq!(first.expect("the pump outlives the hook's panic").raw, &b"PANIC"[..]);
    let second = timeout(Duration::from_secs(2), b.recv()).await.expect("recv timed out");
    assert_eq!(second.expect("the pump keeps receiving").raw, &b"after the panic"[..]);
    assert_eq!(b.counters().pre_ingress_panics, 1);
}

/// The parse a hook made on the receive path is queued with the datagram,
/// so the consumer takes it instead of parsing the datagram again.
#[tokio::test]
async fn a_hook_s_parse_is_queued_with_the_datagram() {
    const OPTIONS: &[u8] = b"OPTIONS sip:bob@127.0.0.1 SIP/2.0\r\n\
        Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-pump\r\n\
        Max-Forwards: 70\r\n\
        From: <sip:alice@example.com>;tag=a1\r\n\
        To: <sip:bob@example.com>\r\n\
        Call-ID: pump@127.0.0.1\r\n\
        CSeq: 1 OPTIONS\r\n\
        Content-Length: 0\r\n\r\n";
    let net = RealSignalingNetwork::new();
    let parser = CustomParser::new();
    let hook: PreIngressHook = Arc::new(move |arrival: &mut Arrival, _src, _depth| {
        arrival.parse(&parser);
        PreIngressAction::Accept
    });
    let a = net.bind_udp(loopback(64)).await.unwrap();
    let b = net.bind_udp(loopback(64).with_pre_ingress(hook)).await.unwrap();

    a.send_to(OPTIONS, b.local_addr()).await.unwrap();

    let pkt = timeout(Duration::from_secs(2), b.recv()).await.expect("recv timed out").unwrap();
    assert_eq!(pkt.raw, OPTIONS);
    let Some(Ok(Ok(SipMessage::Request(req)))) = pkt.parsed.as_deref() else {
        panic!("the hook's parse is queued: {:?}", pkt.parsed);
    };
    assert_eq!(req.call_id().as_str(), "pump@127.0.0.1");
}

/// A pump that ends abnormally — here a receive tap that panics — closes the
/// queue on its way out, so the consumer's `recv()` resolves instead of
/// waiting forever on a pump that is gone.
#[tokio::test]
async fn a_pump_that_panics_closes_the_queue() {
    let net = RealSignalingNetwork::new();
    let a = net.bind_udp(loopback(64)).await.unwrap();
    let b = net.bind_udp(loopback(64)).await.unwrap();
    let tap: sip_net::RecvTap = Arc::new(|_, _| panic!("probe: receive tap panic"));
    assert!(b.install_recv_tap(tap));

    a.send_to(b"ends the pump", b.local_addr()).await.unwrap();

    let ended = timeout(Duration::from_secs(2), b.recv()).await;
    assert!(
        matches!(ended, Ok(None)),
        "the queue closes when the pump ends: {:?}",
        ended.map(|p| p.map(|p| p.raw))
    );
}

#[tokio::test]
async fn real_has_no_transit_or_inflight() {
    let net = RealSignalingNetwork::new();
    assert_eq!(net.transit_delay_ms(), None);
    assert_eq!(net.in_flight(), 0);
    assert!(net.queue_depths().is_empty());
    assert!(net.drain_undeliverable().await.is_empty());
}

/// SO_REUSEPORT sharding (Pass 9): two endpoints bind the SAME addr:port, and
/// every datagram of one flow (one src socket) lands on exactly ONE of them —
/// the kernel 4-tuple flow-hash that preserves per-flow ordering when the
/// proxy shards its recv loop.
#[tokio::test]
async fn reuse_port_shards_one_flow_to_one_socket() {
    let net = RealSignalingNetwork::new();
    // First bind picks the port (reuse_port set so the second can join it).
    let s1 = net.bind_udp(loopback(64).with_reuse_port(true)).await.expect("first reuse-port bind");
    let addr = s1.local_addr();
    let s2 = net
        .bind_udp(BindUdpOpts::new(addr, 64).with_reuse_port(true))
        .await
        .expect("second reuse-port bind on the same port");
    assert_eq!(s2.local_addr(), addr);

    // One flow: a single source socket sends N datagrams to the shared port.
    let uac = net.bind_udp(loopback(64)).await.unwrap();
    const N: usize = 20;
    for i in 0..N {
        uac.send_to(format!("pkt-{i}").as_bytes(), addr).await.unwrap();
    }

    // All N land on exactly one shard, in order. Wait until the kernel has
    // delivered all N (loopback — fast), then drain via try_recv.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while s1.counters().enqueued + s2.counters().enqueued < N as u64 {
        assert!(tokio::time::Instant::now() < deadline, "flow never fully arrived");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (e1, e2) = (s1.counters().enqueued, s2.counters().enqueued);
    assert!(
        (e1 == N as u64 && e2 == 0) || (e2 == N as u64 && e1 == 0),
        "one flow must hash to exactly one shard (got s1={e1}, s2={e2})",
    );
    let receiver = if e1 > 0 { &s1 } else { &s2 };
    let got: Vec<usize> = std::iter::from_fn(|| receiver.try_recv())
        .map(|pkt| {
            std::str::from_utf8(&pkt.raw).unwrap().strip_prefix("pkt-").unwrap().parse().unwrap()
        })
        .collect();
    assert_eq!(got, (0..N).collect::<Vec<_>>(), "per-flow order preserved on one shard");
}

/// Without reuse_port, a second bind on a taken port still fails loudly — and
/// the error is structurally classified as addr-in-use (retryable), so a
/// bounded bind-retry loop never string-matches "Address already in use".
#[tokio::test]
async fn plain_rebind_still_conflicts() {
    let net = RealSignalingNetwork::new();
    let s1 = net.bind_udp(loopback(64)).await.unwrap();
    // Manual unwrap of the Err arm — `Box<dyn UdpEndpoint>` is not Debug.
    let err = match net.bind_udp(BindUdpOpts::new(s1.local_addr(), 64)).await {
        Ok(_) => panic!("non-reuse-port rebind must fail"),
        Err(e) => e,
    };
    assert!(err.is_addr_in_use(), "EADDRINUSE must classify as addr-in-use: {err:?}");
}

/// Once closed, an endpoint's address is free as it drops, a pump that runs on another
/// thread included; what it had queued is still read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_endpoint_frees_its_address_as_it_drops() {
    let net = RealSignalingNetwork::new();
    let [_, _, high, low] = std::process::id().to_be_bytes();
    let of_this_process = std::net::Ipv4Addr::new(127, 63, high, low.clamp(1, 254));
    let own = || BindUdpOpts::new((of_this_process, 0).into(), 8);
    let sender = net.bind_udp(own()).await.unwrap();
    let mut endpoint = net.bind_udp(own()).await.unwrap();
    let addr = endpoint.local_addr();
    for round in 0..200 {
        sender.send_to(b"queued", addr).await.unwrap();
        timeout(Duration::from_secs(2), async {
            while endpoint.queue_depth() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the datagram arrives");
        endpoint.close().await;
        endpoint.close().await;
        assert_eq!(endpoint.recv().await.map(|p| p.raw.to_vec()), Some(b"queued".to_vec()));
        assert!(endpoint.recv().await.is_none(), "it receives no more");
        drop(endpoint);
        endpoint = match net.bind_udp(BindUdpOpts::new(addr, 8)).await {
            Ok(bound) => bound,
            Err(error) => panic!("round {round}: {error}"),
        };
    }
}

// ── UDP-only signalling: fragmentation, reception bound, error taxonomy ──────
//   (ADR-0027 — every socket fragments rather than refusing an oversize
//   datagram, and the receive buffer is bigger than any datagram can be.)

/// Every real bind pins the path-MTU-discovery mode to "never set DF", on both
/// address families. `IP_PMTUDISC_DO` is the mode that would fail an oversize
/// SIP message with EMSGSIZE — the pin exists to foreclose exactly that.
#[cfg(target_os = "linux")]
#[test]
fn every_bound_socket_pins_fragmentation_on_both_families() {
    use std::os::fd::AsRawFd;

    use sip_net::fragmentation::{mtu_discover_mode, PMTUDISC_DO, PMTUDISC_DONT};
    use sip_net::real::build_bound_socket;

    for (addr, ipv4) in [("127.0.0.1:0", true), ("[::1]:0", false)] {
        let socket = build_bound_socket(&loopback_at(addr)).expect("bound socket");
        let mode = mtu_discover_mode(socket.as_raw_fd(), ipv4).expect("readable MTU-discover mode");
        assert_eq!(mode, PMTUDISC_DONT, "{addr} must be pinned to fragment");
        assert_ne!(mode, PMTUDISC_DO, "{addr} must never refuse an oversize datagram");
    }
}

/// An IPv6 socket serves IPv6 alone, the wildcard bind included: no IPv4-mapped
/// source reaches the stack.
#[test]
fn an_ipv6_socket_is_ipv6_only() {
    use sip_net::real::build_bound_socket;

    for addr in ["[::]:0", "[::1]:0"] {
        let socket = build_bound_socket(&loopback_at(addr)).expect("bound socket");
        assert!(socket.only_v6().expect("readable IPV6_V6ONLY"), "{addr}");
    }
}

/// A requested `SO_SNDBUF` reaches the socket. The kernel reports twice the
/// request back (it doubles for its own overhead and clamps only at
/// `net.core.wmem_max`, which no host sets below this request), a value the
/// 212 992 default never equals.
#[cfg(target_os = "linux")]
#[test]
fn a_requested_send_buffer_is_applied_to_the_socket() {
    use sip_net::real::build_bound_socket;

    let requested = 32_768;
    let socket =
        build_bound_socket(&loopback(64).with_send_buffer(requested)).expect("bound socket");
    let effective = socket.send_buffer_size().expect("readable SO_SNDBUF");
    assert_eq!(effective, 2 * requested, "SO_SNDBUF is not the request");

    let default = build_bound_socket(&loopback(64))
        .expect("bound socket")
        .send_buffer_size()
        .expect("readable SO_SNDBUF");
    assert!(default > 0, "the kernel default is still what an unstated bind gets");
}

/// A requested `SO_RCVBUF` reaches the socket, and the bound endpoint reports
/// what the kernel granted: twice the request, since `rmem_max` is at least
/// 212 992 on every Linux host.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_requested_receive_buffer_is_applied_and_read_back() {
    use sip_net::real::build_bound_socket;

    let requested = 32_768;
    let socket =
        build_bound_socket(&loopback(64).with_recv_buffer(requested)).expect("bound socket");
    let effective = socket.recv_buffer_size().expect("readable SO_RCVBUF");
    assert_eq!(effective, 2 * requested, "SO_RCVBUF is not the request");

    let net = RealSignalingNetwork::new();
    let ep = net.bind_udp(loopback(64).with_recv_buffer(requested)).await.unwrap();
    let buffers = ep.socket_buffers().expect("a real endpoint reports its buffers");
    assert_eq!(buffers.recv, 2 * requested, "the endpoint reports what the kernel granted");
    assert!(buffers.send > 0);
}

/// Datagrams the kernel drops on a full receive buffer are counted on the
/// endpoint. The runtime is current-thread and the test never yields between
/// the sends and the reads, so the receive pump cannot drain the buffer. The
/// read polls with a thread sleep because loopback delivery may complete in
/// ksoftirqd after `send_to` returns.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
async fn kernel_receive_drops_are_counted_on_the_endpoint() {
    let net = RealSignalingNetwork::new();
    // The kernel raises a 1-byte request to its floor: a few datagrams fill it.
    let ep = net.bind_udp(loopback(64).with_recv_buffer(1)).await.unwrap();
    assert_eq!(ep.counters().kernel_rx_dropped, 0);

    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let datagram = vec![b'x'; 1_000];
    for _ in 0..64 {
        sender.send_to(&datagram, ep.local_addr()).unwrap();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut dropped = ep.counters().kernel_rx_dropped;
    while dropped == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        dropped = ep.counters().kernel_rx_dropped;
    }
    assert!(dropped > 0, "64 datagrams into a floor-sized buffer dropped none");
    assert!(dropped < 64, "the buffer held none of them");
}

/// A loopback address on this host whose path carries `len` bytes in ONE
/// datagram, probed with a plain socket before the stack is asked to do it.
/// `None` where no loopback can: a VM or container whose "loopback" is really a
/// 1 500-MTU device that drops IP fragments (WSL2 mirrored networking routes
/// `127.0.0.1` over exactly such a device). The size-dependent tests state that
/// skip rather than asserting a host property this stack does not own.
fn loopback_carrying(len: usize) -> Option<&'static str> {
    for addr in ["[::1]:0", "127.0.0.1:0"] {
        let (Ok(a), Ok(b)) = (std::net::UdpSocket::bind(addr), std::net::UdpSocket::bind(addr))
        else {
            continue;
        };
        let Ok(dst) = b.local_addr() else { continue };
        if b.set_read_timeout(Some(Duration::from_millis(500))).is_err() {
            continue;
        }
        if a.send_to(&vec![0u8; len], dst).is_err() {
            continue;
        }
        let mut buf = vec![0u8; 65_536];
        if matches!(b.recv_from(&mut buf), Ok((n, _)) if n == len) {
            return Some(addr);
        }
    }
    None
}

/// [`loopback`] on a given address.
fn loopback_on(addr: &str, queue_max: usize) -> BindUdpOpts {
    BindUdpOpts::new(addr.parse().unwrap(), queue_max)
}

/// A 9 000-byte datagram — over any Ethernet MTU — round-trips whole. NOTE: on
/// loopback (MTU 65 536) this does NOT prove IP fragmentation; it proves the
/// send path accepts a message far past the wire MTU and the receive path
/// hands it up intact. The fragmentation proof needs a real 1500-MTU link and
/// lives in the `#[ignore]`d slow lane below.
#[tokio::test]
async fn a_datagram_past_any_ethernet_mtu_round_trips_on_loopback() {
    let Some(addr) = loopback_carrying(9_000) else {
        eprintln!("SKIP: no loopback path on this host carries a 9000-byte datagram");
        return;
    };
    let net = RealSignalingNetwork::new();
    let a = net.bind_udp(loopback_on(addr, 64)).await.unwrap();
    let b = net.bind_udp(loopback_on(addr, 64)).await.unwrap();

    let big = vec![b'x'; 9_000];
    a.send_to(&big, b.local_addr()).await.expect("a 9000-byte send is accepted");

    let pkt = timeout(Duration::from_secs(2), b.recv())
        .await
        .expect("recv timed out")
        .expect("queue closed");
    assert_eq!(pkt.raw.len(), 9_000, "the datagram arrives whole");
    assert_eq!(pkt.raw, big);
}

/// The largest datagram UDP can carry arrives with its exact length: the
/// receive buffer is strictly larger than `MAX_UDP_PAYLOAD`, so `recv_from`
/// never truncates a message into a torn one.
#[tokio::test]
async fn the_largest_possible_datagram_arrives_at_its_exact_length() {
    let Some(addr) = loopback_carrying(sip_net::MAX_UDP_PAYLOAD) else {
        eprintln!("SKIP: no loopback path on this host carries a max-size datagram");
        return;
    };
    let net = RealSignalingNetwork::new();
    let a = net.bind_udp(loopback_on(addr, 64)).await.unwrap();
    let b = net.bind_udp(loopback_on(addr, 64)).await.unwrap();

    let max = vec![b'y'; sip_net::MAX_UDP_PAYLOAD];
    a.send_to(&max, b.local_addr()).await.expect("a max-size send is accepted");

    let pkt = timeout(Duration::from_secs(2), b.recv())
        .await
        .expect("recv timed out")
        .expect("queue closed");
    assert_eq!(pkt.raw.len(), sip_net::MAX_UDP_PAYLOAD, "no silent truncation");
}

/// A SIP INVITE the size of the largest one a real network carries (just under
/// 2 kB — past every 1 500-byte path) crosses the socket and still parses as
/// the message it was.
#[tokio::test]
async fn an_oversize_invite_crosses_the_socket_and_still_parses() {
    use sip_message::parser::custom::CustomParser;
    use sip_message::{SipMessage, SipParser};

    let Some(addr) = loopback_carrying(2_048) else {
        eprintln!("SKIP: no loopback path on this host carries a 2 kB datagram");
        return;
    };
    let net = RealSignalingNetwork::new();
    let a = net.bind_udp(loopback_on(addr, 64)).await.unwrap();
    let b = net.bind_udp(loopback_on(addr, 64)).await.unwrap();

    let invite = oversize_invite(1_975);
    assert!(invite.len() >= 1_975, "the fixture must outgrow a 1500-byte path");
    a.send_to(invite.as_bytes(), b.local_addr()).await.expect("the INVITE is accepted");

    let pkt = timeout(Duration::from_secs(2), b.recv())
        .await
        .expect("recv timed out")
        .expect("queue closed");
    assert_eq!(pkt.raw.len(), invite.len(), "the INVITE arrives whole");
    let parsed = CustomParser::new().parse(&pkt.raw).expect("a readable INVITE");
    match parsed {
        SipMessage::Request(req) => assert_eq!(req.method().as_str(), "INVITE"),
        SipMessage::Response(_) => panic!("a request was sent"),
    }
}

/// A well-formed INVITE padded with extension header lines until it is at
/// least `at_least` bytes — the shape of a real oversize INVITE (long Route
/// sets, identity and charging headers, a big SDP), synthesized rather than
/// captured.
fn oversize_invite(at_least: usize) -> String {
    let mut msg = String::from(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK0123456789abcdef\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alice-tag\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: oversize-invite@example.com\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@127.0.0.1:5060>\r\n\
         Content-Type: application/sdp\r\n",
    );
    let body = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
    let mut i = 0;
    while msg.len() + body.len() + 32 < at_least {
        msg.push_str(&format!("X-Padding-{i}: {}\r\n", "p".repeat(48)));
        i += 1;
    }
    msg.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    msg.push_str(body);
    msg
}

// ── Slow lane: fragmentation across a real 1 500-MTU link ───────────────────
//
// The default lane above cannot prove IP fragmentation: a loopback path either
// has a 65 536-byte MTU (nothing fragments) or drops fragments outright. These
// tests build a private network namespace whose loopback is pinned to MTU
// 1 500, then re-invoke this same test binary inside it — so the assertions run
// against the stack's own sockets, on a path that genuinely fragments.

/// Set on the re-invoked child so it runs the probe instead of setting up a
/// second namespace.
const CHILD_ENV: &str = "SIP_NET_FRAGMENTATION_CHILD";

/// What a child probe prints once its assertions have actually run.
const PROBE_RAN: &str = "fragmentation probe ran";

/// `child`'s name as libtest reports it: its path inside this test crate.
fn test_name(child: &str) -> String {
    match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::{child}"),
        None => child.to_owned(),
    }
}

/// Run `child` (a test fn of this module) inside a fresh user+network
/// namespace whose loopback carries a 1 500-byte MTU, with `extra` shell lines
/// applied first. `None` when the namespace could not be built at all —
/// `unshare`/`ip` missing or refused — which is a host capability, not a
/// finding.
fn run_in_1500_mtu_netns(child: &str, extra: &str) -> Option<bool> {
    use std::process::Command;

    let exe = std::env::current_exe().ok()?;
    let child = test_name(child);
    let script = format!(
        "set -e\n\
         ip link set lo up\n\
         ip link set lo mtu 1500\n\
         {extra}\n\
         exec \"$1\" --exact {child} --ignored --nocapture\n"
    );
    let out = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "--", "bash", "-c", &script, "bash"])
        .arg(&exe)
        .env(CHILD_ENV, "1")
        .output()
        .ok()?;
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    // The namespace itself failed to come up (no unshare privileges, no `ip`,
    // no nft): not a verdict on the stack.
    if !out.status.success() && !text.contains("test result") {
        eprintln!("SKIP: could not build a 1500-MTU namespace: {text}");
        return None;
    }
    if !out.status.success() {
        eprintln!("{text}");
    }
    // A child that skipped its own body would still report success, so the
    // probe states that it ran and the parent demands that statement.
    assert!(text.contains(PROBE_RAN), "the child probe never ran inside the namespace: {text}");
    Some(out.status.success())
}

/// On a path that genuinely fragments, an oversize SIP datagram still leaves
/// and still arrives whole. The DISCRIMINATING assertion is the pair: the
/// socket is not in `IP_PMTUDISC_DO` (under which this send returns EMSGSIZE),
/// AND the 4 000-byte send succeeds. Either half alone proves nothing.
#[test]
#[ignore = "real-clock UDP in an unshare netns — slow lane (just test-slow); needs unshare"]
fn an_oversize_datagram_crosses_a_1500_mtu_link() {
    if std::env::var_os(CHILD_ENV).is_some() {
        return; // the child runs `fragmentation_probe`
    }
    let Some(ok) = run_in_1500_mtu_netns("fragmentation_probe", "") else {
        return;
    };
    assert!(ok, "the oversize datagram must cross a 1500-MTU link");
}

/// Losing ONE non-first fragment loses the whole message: the receiver sees
/// nothing at all (never a truncated SIP message), which is what makes the
/// transaction layer's retransmission the recovery mechanism. Non-first
/// fragments carry no UDP ports, so the drop matches on the fragment offset —
/// a port match cannot select them.
#[test]
#[ignore = "real-clock UDP in an unshare netns — slow lane (just test-slow); needs unshare + nft"]
fn a_dropped_non_first_fragment_loses_the_whole_message() {
    if std::env::var_os(CHILD_ENV).is_some() {
        return; // the child runs `fragment_loss_probe`
    }
    // Priority `raw` (-300): netfilter reassembles before the filter hooks, so
    // a rule any later would see one whole datagram and match nothing.
    let extra = "nft add table ip fragloss\n\
                 nft add chain ip fragloss pre '{ type filter hook prerouting priority -300; }'\n\
                 nft add rule ip fragloss pre ip frag-off '&' 0x1fff != 0 drop\n";
    let Some(ok) = run_in_1500_mtu_netns("fragment_loss_probe", extra) else {
        return;
    };
    assert!(ok, "a lost non-first fragment must lose the whole message");
}

/// A next hop the kernel cannot resolve holds every datagram sent to it on
/// the neighbour's unresolved queue, still charged to the sending socket,
/// for the whole ARP solicit cycle (seconds). The send buffer fills and a
/// blocking send would suspend until the cycle ends. The endpoint's contract
/// is that it never suspends: the send fails `WouldBlock` at once, is
/// counted, and the caller keeps its loop.
#[test]
#[ignore = "real-clock UDP in an unshare netns — slow lane (just test-slow); needs unshare"]
fn a_send_toward_an_unresolvable_next_hop_never_suspends() {
    if std::env::var_os(CHILD_ENV).is_some() {
        return; // the child runs `unresolved_next_hop_probe`
    }
    // A veth pair with nobody at the far address: ARP for 10.99.0.2 goes out
    // and is never answered, so the neighbour entry stays INCOMPLETE.
    let extra = "ip link add v0 type veth peer name v1\n\
                 ip addr add 10.99.0.1/24 dev v0\n\
                 ip link set v0 up\n\
                 ip link set v1 up\n";
    let Some(ok) = run_in_1500_mtu_netns("unresolved_next_hop_probe", extra) else {
        return;
    };
    assert!(ok, "a send toward an unresolvable next hop must fail fast, never suspend");
}

/// The child of [`a_send_toward_an_unresolvable_next_hop_never_suspends`].
#[tokio::test]
#[ignore = "child probe — runs only inside the slow lane's namespace"]
async fn unresolved_next_hop_probe() {
    use std::time::Instant;

    use sip_net::types::SendErrorKind;

    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    // The smallest send buffer the kernel grants (it clamps the request up to
    // its floor): two or three SIP-sized datagrams fill it.
    let opts = BindUdpOpts::new("10.99.0.1:0".parse().unwrap(), 64).with_send_buffer(1);
    let net = RealSignalingNetwork::new();
    let a = net.bind_udp(opts).await.unwrap();
    let dead: std::net::SocketAddr = "10.99.0.2:5060".parse().unwrap();
    let datagram = vec![b'z'; 1_400];

    let started = Instant::now();
    let mut would_block = 0u32;
    for _ in 0..64 {
        match a.send_to(&datagram, dead).await {
            Ok(()) => {}
            Err(e) if e.kind == SendErrorKind::WouldBlock => would_block += 1,
            Err(e) => panic!("unexpected send failure: {e:?}"),
        }
    }
    let elapsed = started.elapsed();
    // One ARP cycle is 3 × 1 s of solicits: a suspended send shows as seconds,
    // a refused one as microseconds.
    assert!(
        elapsed < Duration::from_millis(500),
        "64 sends toward the unresolved next hop took {elapsed:?}: the send suspended"
    );
    assert!(would_block > 0, "the pinned send buffer must refuse a send, not absorb 64 of them");
    assert_eq!(
        a.counters().send_would_block,
        u64::from(would_block),
        "every refused send is counted on the endpoint"
    );
    println!("{PROBE_RAN}: {would_block} of 64 sends refused in {elapsed:?}");
}

/// The child of [`an_oversize_datagram_crosses_a_1500_mtu_link`].
#[tokio::test]
#[ignore = "child probe — runs only inside the slow lane's namespace"]
async fn fragmentation_probe() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        use sip_net::fragmentation::{mtu_discover_mode, PMTUDISC_DO};
        use sip_net::real::build_bound_socket;

        let probe = build_bound_socket(&loopback(64)).unwrap();
        let mode = mtu_discover_mode(probe.as_raw_fd(), true).unwrap();
        assert_ne!(
            mode, PMTUDISC_DO,
            "under IP_PMTUDISC_DO this send returns EMSGSIZE instead of fragmenting",
        );
    }

    let net = RealSignalingNetwork::new();
    let a = net.bind_udp(loopback(64)).await.unwrap();
    let b = net.bind_udp(loopback(64)).await.unwrap();

    let big = vec![b'z'; 4_000];
    a.send_to(&big, b.local_addr()).await.expect("the 4000-byte send succeeds");

    let pkt = timeout(Duration::from_secs(2), b.recv())
        .await
        .expect("the fragmented datagram must arrive")
        .expect("queue closed");
    assert_eq!(pkt.raw.len(), 4_000, "reassembled whole");
    println!("{PROBE_RAN}");
}

/// The child of [`a_dropped_non_first_fragment_loses_the_whole_message`].
#[tokio::test]
#[ignore = "child probe — runs only inside the slow lane's namespace"]
async fn fragment_loss_probe() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let net = RealSignalingNetwork::new();
    let a = net.bind_udp(loopback(64)).await.unwrap();
    let b = net.bind_udp(loopback(64)).await.unwrap();

    let big = vec![b'z'; 4_000];
    a.send_to(&big, b.local_addr())
        .await
        .expect("the send still succeeds — the loss is downstream");

    let nothing = timeout(Duration::from_millis(500), b.recv()).await;
    assert!(nothing.is_err(), "a message missing a fragment is never delivered in part");

    // A datagram that needs no fragment still crosses, so the drop rule is
    // selective — the receiver is not simply deaf.
    let small = vec![b'z'; 1_000];
    a.send_to(&small, b.local_addr()).await.unwrap();
    let pkt = timeout(Duration::from_secs(2), b.recv())
        .await
        .expect("an unfragmented datagram still arrives")
        .expect("queue closed");
    assert_eq!(pkt.raw.len(), 1_000);
    println!("{PROBE_RAN}");
}
