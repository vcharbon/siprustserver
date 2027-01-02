//! Secured calls on the host's own sockets, with parties that are not the
//! relay's code: a caller on the `srtp` crate's contexts, under each suite;
//! ffmpeg, which has an SRTP of its own, at both ends; and libsrtp at both ends,
//! under each suite, for the GCM ones ffmpeg does not have.

use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::num::NonZeroU16;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use media_relay::{MediaSockets, RelayHandle, StatedKeys};
use media_relay_core::{FarAddress, RelayConfig, SessionId, Side};
use srtp::{sdes, MasterKey, Protector, Suite, Unprotector};

use crate::keyring::{copy, number_of, numbered, party_key, SUITE};

const SESSION: SessionId = SessionId(1);
/// Below the ports the host hands out.
const FIRST_PORT: u16 = 21000;
const SOURCES: NonZeroU16 = NonZeroU16::new(8).unwrap();

/// The second octet of the relay's address.
const RELAY: u8 = 120;

/// A loopback address of this process, its second octet `host`.
fn own_ip(host: u8) -> IpAddr {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    IpAddr::V4(Ipv4Addr::new(127, host, high, low.clamp(1, 254)))
}

fn relay_on(ip: IpAddr) -> RelayHandle {
    let config = RelayConfig::new(ip, FIRST_PORT, 4, Duration::from_secs(30)).unwrap();
    media_relay::spawn(Arc::new(MediaSockets), config).0
}

/// `side` opened under `suite` and stated at `far`, its party's key the `n`th:
/// its RTP port, and our key.
async fn secured(
    relay: &RelayHandle,
    side: Side,
    suite: Suite,
    far: SocketAddr,
    n: u8,
) -> (SocketAddr, Arc<MasterKey>) {
    let grant = relay.open_secured(SESSION, "sockets", side, &[suite]).await.unwrap();
    let ours = grant.keys[0].key.clone();
    let party = Arc::new(party_key(suite, n));
    let keys = StatedKeys { tag: grant.keys[0].tag, ours: ours.clone(), party };
    let far = FarAddress::new(far);
    relay.expect_secured_far(SESSION, side, far, Some(keys), None).await.unwrap();
    (SocketAddr::new(own_ip(RELAY), grant.ports.rtp), ours)
}

/// The next datagram at `socket`.
async fn heard(socket: &tokio::net::UdpSocket) -> Vec<u8> {
    let mut buffer = vec![0; 2048];
    let read = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buffer)).await;
    buffer.truncate(read.expect("a datagram is heard").unwrap());
    buffer
}

fn party(host: u8) -> tokio::net::UdpSocket {
    let socket = UdpSocket::bind((own_ip(host), 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    tokio::net::UdpSocket::from_std(socket).unwrap()
}

/// The caller secured, the callee in the clear, a packet each way at a time.
#[tokio::test]
async fn a_secured_caller_and_a_clear_callee_hear_each_other_under_each_suite() {
    let (alice, bob) = (party(121), party(122));
    for (n, suite) in (1..).zip(Suite::ALL) {
        let relay = relay_on(own_ip(RELAY));
        let (a, ours) = secured(&relay, Side::A, suite, alice.local_addr().unwrap(), n).await;
        let b = relay.open(SESSION, "sockets", Side::B).await.unwrap();
        let far = FarAddress::new(bob.local_addr().unwrap());
        relay.expect_far(SESSION, Side::B, far).await.unwrap();
        let b = SocketAddr::new(own_ip(RELAY), b.rtp);
        let mut speaks = Protector::new(party_key(suite, n), SOURCES);
        let mut hears = Unprotector::new(copy(&ours), SOURCES);
        for number in 65_500..65_560 {
            let said = numbered(number, 172);
            let mut buffer = said.clone();
            buffer.resize(200, 0);
            let sealed = speaks.protect_rtp(&mut buffer, said.len()).unwrap();
            alice.send_to(sealed, a).await.unwrap();
            assert_eq!(heard(&bob).await, said, "{suite:?}");
            bob.send_to(&said, b).await.unwrap();
            let mut sealed = heard(&alice).await;
            assert_ne!(sealed[12..172], said[12..], "{suite:?}: in the clear");
            let opened = hears.unprotect_rtp(&mut sealed).unwrap();
            assert_eq!(number_of(opened), number, "{suite:?}");
        }
        relay.close().await.unwrap();
    }
}

/// The power of `pcm` at `hertz` over its whole power (Goertzel).
fn share_of(pcm: &[i16], hertz: f64) -> f64 {
    let turn = 2.0 * (std::f64::consts::TAU * hertz / 8000.0).cos();
    let (mut before, mut last, mut whole) = (0.0, 0.0, 0.0);
    for sample in pcm.iter().copied().map(f64::from) {
        (before, last) = (last, sample + turn * last - before);
        whole += sample * sample;
    }
    let at = before * before + last * last - turn * before * last;
    2.0 * at / (whole * pcm.len() as f64)
}

/// One ffmpeg speaks a tone to side A, another hears it from side B, each under
/// its key and the relay's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "runs the host's ffmpeg, real clock >= 1 s"]
async fn ffmpeg_hears_ffmpeg_through_two_secured_sides() {
    let speaker = SocketAddr::new(own_ip(123), 23000);
    let listener = SocketAddr::new(own_ip(124), 23100);
    let relay = relay_on(own_ip(RELAY));
    let (a, _) = secured(&relay, Side::A, SUITE, speaker, 1).await;
    let (_, ours) = secured(&relay, Side::B, SUITE, listener, 2).await;

    let directory = std::env::temp_dir().join(format!("srtp-sockets-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let [described, heard] = ["listener.sdp", "heard.s16"].map(|name| directory.join(name));
    let (ip, port) = (listener.ip(), listener.port());
    let inline = sdes::write(&ours);
    let sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP 0\r\na=crypto:1 {} {}\r\n",
        SUITE.name(),
        inline.as_str()
    );
    std::fs::write(&described, sdp).unwrap();
    let mut hears = Command::new("ffmpeg")
        .args(["-nostdin", "-loglevel", "error", "-y"])
        .args(["-protocol_whitelist", "file,crypto,udp,rtp,srtp", "-i"])
        .arg(&described)
        .args(["-t", "1", "-f", "s16le", "-ar", "8000", "-ac", "1"])
        .arg(&heard)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let params = sdes::write(&party_key(SUITE, 1));
    let params = params.as_str().strip_prefix("inline:").unwrap().to_owned();
    let to = format!("srtp://{a}?localaddr={}&localport={}", speaker.ip(), speaker.port());
    let mut speaks = Command::new("ffmpeg")
        .args(["-nostdin", "-loglevel", "error", "-re"])
        .args(["-f", "lavfi", "-i", "sine=frequency=440:sample_rate=8000:duration=6"])
        .args(["-c:a", "pcm_mulaw", "-f", "rtp"])
        .args(["-srtp_out_suite", SUITE.name(), "-srtp_out_params", &params, &to])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let listened = tokio::task::spawn_blocking(move || hears.wait()).await.unwrap().unwrap();
    speaks.kill().unwrap();
    speaks.wait().unwrap();
    let report = relay.query(SESSION).await.unwrap().unwrap();
    let octets = std::fs::read(&heard).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(listened.success(), "{report:?}");
    let pcm: Vec<i16> =
        octets.as_chunks::<2>().0.iter().map(|two| i16::from_le_bytes(*two)).collect();
    assert_eq!(pcm.len(), 8000, "a second is heard: {report:?}");
    assert!(share_of(&pcm, 440.0) > 0.9, "the tone: {}", share_of(&pcm, 440.0));
    let side_a = report.side(Side::A).unwrap().counters;
    assert!(side_a.received.bytes > 8000, "{side_a:?}");
    assert_eq!(side_a.dropped_not_authentic, 0);
    relay.close().await.unwrap();
}

/// The key and salt of `key` in base64.
fn keying(key: &MasterKey) -> String {
    sdes::write(key).as_str().strip_prefix("inline:").unwrap().to_owned()
}

/// A party on libsrtp at `at`, under `own`, the relay's side at `relay` under
/// `ours`, once it is bound.
fn libsrtp_party(
    suite: Suite,
    [own, ours]: [&MasterKey; 2],
    [at, relay]: [SocketAddr; 2],
    role: &str,
) -> (Child, BufReader<std::process::ChildStdout>) {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/libsrtp_party.py");
    let mut party = Command::new("python3")
        .args([script, suite.name(), &keying(own), &keying(ours)])
        .args([at.to_string(), relay.to_string(), role.to_owned()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = BufReader::new(party.stdout.take().unwrap());
    let mut line = String::new();
    said.read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n", "{suite:?}: {role}");
    (party, said)
}

/// One party says 120 packets across a rollover, and 12 reports; the other sends
/// back what it opens, and the first opens that as it said it. So each way the
/// relay opens what libsrtp sealed and libsrtp opens what the relay sealed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "runs the host's python3 and libsrtp 2, real clock >= 1 s"]
async fn libsrtp_hears_libsrtp_through_two_secured_sides_under_each_suite() {
    let speaker = SocketAddr::new(own_ip(125), 23_200);
    let echo = SocketAddr::new(own_ip(126), 23_300);
    for suite in Suite::ALL {
        let relay = relay_on(own_ip(RELAY));
        let (a, ours_a) = secured(&relay, Side::A, suite, speaker, 1).await;
        let (b, ours_b) = secured(&relay, Side::B, suite, echo, 2).await;
        let keys = [&party_key(suite, 2), &*ours_b];
        let (mut echoes, _) = libsrtp_party(suite, keys, [echo, b], "echoes");
        let keys = [&party_key(suite, 1), &*ours_a];
        let (mut speaks, mut said) = libsrtp_party(suite, keys, [speaker, a], "speaks");
        speaks.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let heard = tokio::task::spawn_blocking(move || {
            let mut heard = String::new();
            said.read_line(&mut heard).unwrap();
            assert!(speaks.wait().unwrap().success() && echoes.wait().unwrap().success());
            heard
        });
        assert_eq!(heard.await.unwrap(), "132\n", "{suite:?}");
        let report = relay.query(SESSION).await.unwrap().unwrap();
        for side in [Side::A, Side::B] {
            let counters = report.side(side).unwrap().counters;
            assert_eq!((counters.received.packets, counters.received_rtcp.packets), (132, 12));
            assert_eq!(counters.sent.packets, 132, "{suite:?}: {counters:?}");
        }
        relay.close().await.unwrap();
    }
}
