//! The port under faulty and hostile replies: a reply twice, a reply after
//! its request was given up, a cookie no request awaits, a datagram with no
//! cookie, a reply of more values than the reader reads, one that frames but
//! does not read, a refusal, a warning, the pending bound reached, a list
//! the relay never answers (one too large for a datagram). Each is answered
//! as a refusal or unreachable, counted, and leaves no waiter behind. Two
//! instances never send a cookie alike, and a tag a cookie cannot carry
//! whole, a list limit past what a whole list holds, and an unspecified
//! media or control address, IPv4-mapped IPv6 included, are refused.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{AnchorCommand, AnchorPort, AnchorSideId, Answer, Direction, Far, Open};
use media_relay_rtpengine::{RtpenginePort, Settings, StartError};
use rtpengine_ng::frame;
use sip_net::{BindUdpOpts, SignalingNetwork};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::relay::{at, Bench, BIND, CONTROL, MEDIA, OK, UNKNOWN};

const SESSION: &str = "example-1";

fn far(session: &str, rtp: &str) -> AnchorCommand {
    AnchorCommand::Far(Far::new(session, AnchorSideId::Callee, at(rtp), None, Direction::SendRecv))
}

fn callee_far() -> AnchorCommand {
    far(SESSION, "203.0.113.62:17000")
}

#[tokio::test(start_paused = true)]
async fn a_reply_sent_twice_is_taken_once_and_the_second_counted_an_orphan() {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let sent = tokio::spawn(async move { port.send(&callee_far()).await });
    let request = bench.next().await;
    bench.reply(&request, OK).await;
    bench.reply(&request, OK).await;
    assert_eq!(sent.await.unwrap(), Ok(Answer::Taken));
    tokio::time::sleep(Duration::from_millis(10)).await;
    let counters = bench.port.counters();
    assert_eq!((counters.orphans, counters.refused), (1, 0));
    assert_eq!(bench.port.pending(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_reply_after_its_command_was_given_up_is_an_orphan_and_changes_nothing() {
    let bench = Bench::new().await;
    let answer = bench.port.send(&callee_far()).await;
    assert!(answer.is_err(), "{answer:?}");
    let sends = bench.drained();
    bench.reply(&sends[0], OK).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(bench.port.counters().orphans, 1);
    assert_eq!(bench.port.pending(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_reply_under_a_cookie_no_request_awaits_is_dropped_and_the_command_still_waits() {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let sent = tokio::spawn(async move { port.send(&callee_far()).await });
    let request = bench.next().await;
    let stranger = rtpengine_ng::frame::write("node-z.1.1", OK.as_bytes());
    bench.relay.send_to(&stranger, request.src).await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(bench.port.counters().orphans, 1);
    bench.reply(&request, UNKNOWN).await;
    assert_eq!(sent.await.unwrap(), Ok(Answer::NotHeld));
}

#[tokio::test(start_paused = true)]
async fn a_datagram_with_no_cookie_is_malformed_and_the_command_still_waits() {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let sent = tokio::spawn(async move { port.send(&callee_far()).await });
    let request = bench.next().await;
    for datagram in [b"no-space-at-all".as_slice(), b" d6:result2:oke", b"\x01\x02 de"] {
        bench.relay.send_to(datagram, request.src).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(bench.port.counters().malformed, 3);
    bench.reply(&request, OK).await;
    assert_eq!(sent.await.unwrap(), Ok(Answer::Taken));
    assert_eq!(bench.port.pending(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_reply_of_more_values_than_the_reader_reads_reaches_its_command_which_finds_it_unreadable(
) {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let sent = tokio::spawn(async move { port.send(&callee_far()).await });
    let request = bench.next().await;
    let mut oversized = request.cookie().into_bytes();
    oversized.extend_from_slice(b" d5:callsl");
    oversized.extend(std::iter::repeat_n(b"1:a".as_slice(), 5_000).flatten());
    oversized.extend_from_slice(b"e6:result2:oke");
    bench.relay.send_to(&oversized, request.src).await.unwrap();
    let answer = sent.await.unwrap();
    assert_eq!(
        answer,
        Err(b2bua::anchor::Unreachable(
            "rtpengine reply unreadable: the body is no bencode value: more than 4096 values"
                .into()
        ))
    );
    let counters = bench.port.counters();
    assert_eq!((counters.malformed, counters.unreadable, counters.orphans), (0, 1, 0));
    assert_eq!(bench.port.pending(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_reply_that_frames_but_does_not_read_makes_the_command_unreachable_and_is_counted() {
    let bench = Bench::new().await;
    for reply in ["d6:resulti1ee", "d6:result5:maybee", "de", "d6:result4:ponge"] {
        let port = bench.port.clone();
        let sent = tokio::spawn(async move { port.send(&callee_far()).await });
        let request = bench.next().await;
        bench.reply(&request, reply).await;
        let answer = sent.await.unwrap();
        assert!(answer.is_err(), "{reply}: {answer:?}");
    }
    assert_eq!(bench.port.counters().unreadable, 4);
    assert_eq!(bench.port.pending(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_refusal_and_a_load_limit_are_refused_with_their_reason_a_warning_is_taken_and_counted() {
    let bench = Bench::new().await;
    let cases = [
        (
            "d6:result5:error12:error-reason16:Ran out of portse",
            Answer::Refused("Ran out of ports".into()),
        ),
        (
            "d6:result10:load limit7:message30:Parallel session limit reachede",
            Answer::Refused("Parallel session limit reached".into()),
        ),
        ("d7:warning14:example notice6:result2:oke", Answer::Taken),
    ];
    for (reply, expected) in cases {
        let port = bench.port.clone();
        let sent = tokio::spawn(async move { port.send(&callee_far()).await });
        let request = bench.next().await;
        bench.reply(&request, reply).await;
        assert_eq!(sent.await.unwrap(), Ok(expected), "{reply}");
    }
    let counters = bench.port.counters();
    assert_eq!((counters.refused, counters.warnings), (2, 1));
}

#[tokio::test(start_paused = true)]
async fn past_the_pending_bound_a_command_is_unreachable_unsent_and_an_opening_stays_pending() {
    let mut settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    settings.pending_max = 2;
    let bench = Bench::with(settings).await;
    let mut waiting = Vec::new();
    for session in ["example-1", "example-2"] {
        let port = bench.port.clone();
        waiting.push(tokio::spawn(
            async move { port.send(&far(session, "203.0.113.62:17000")).await },
        ));
        bench.next().await;
    }
    assert_eq!(bench.port.pending(), 2);
    let refused = bench.port.send(&far("example-3", "203.0.113.62:17000")).await;
    assert!(refused.is_err(), "{refused:?}");
    let port = bench.port.clone();
    let mut open = tokio::spawn(async move { port.open(&Open::new("example-4", "pair-1")).await });
    let pending = tokio::time::timeout(Duration::from_secs(5), &mut open).await;
    assert!(pending.is_err(), "an opening past the bound ended: {pending:?}");
    let unsent: Vec<String> = bench.drained().iter().map(|r| r.text("call-id").unwrap()).collect();
    assert!(!unsent.iter().any(|s| s == "example-3" || s == "example-4"), "{unsent:?}");
    assert_eq!(bench.port.counters().pending_full, 2);
    open.abort();
    for waiter in waiting {
        assert!(waiter.await.unwrap().is_err());
    }
    assert_eq!(bench.port.pending(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_list_the_relay_never_answers_is_unreachable_within_the_send_bound() {
    let bench = Bench::new().await;
    let started = tokio::time::Instant::now();
    let listed = bench.port.list().await;
    assert!(listed.is_err(), "{listed:?}");
    assert!(started.elapsed() <= Duration::from_secs(1), "{:?}", started.elapsed());
    assert_eq!(bench.port.pending(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_list_naming_one_name_twice_is_one_name() {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let listed = tokio::spawn(async move { port.list().await });
    let list = bench.next().await;
    bench.reply(&list, "d5:callsl9:example-19:example-1e6:result2:oke").await;
    assert_eq!(listed.await.unwrap().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn two_instances_of_one_boot_nonce_never_send_a_cookie_alike() {
    let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
    let relay = net.bind_udp(BindUdpOpts::new(at(CONTROL), 64)).await.unwrap();
    let mut cookies = BTreeSet::new();
    for (instance, bind) in [("node-a", "198.51.100.1:41000"), ("node-b", "198.51.100.2:41000")] {
        let settings = Settings::new("pair-1", at(CONTROL), at(bind), instance, "main", MEDIA);
        let (port, _reader) = RtpenginePort::start(settings, &*net, 7).await.unwrap();
        for _ in 0..3 {
            let _ = port.send(&callee_far()).await;
            let _ = port.send(&far(SESSION, "203.0.113.64:17100")).await;
        }
        while let Some(packet) = relay.try_recv() {
            cookies.insert((instance, frame::cookie_of(&packet.raw).unwrap().to_owned()));
        }
    }
    let distinct: BTreeSet<&String> = cookies.iter().map(|(_, cookie)| cookie).collect();
    assert_eq!(distinct.len(), 12, "{cookies:?}");
}

#[tokio::test(start_paused = true)]
async fn an_instance_tag_a_cookie_cannot_carry_whole_is_refused_at_start() {
    let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
    for instance in ["node-0123456789abcdef-1", "node.a", "node a", "nœud"] {
        let settings = Settings::new("pair-1", at(CONTROL), at(BIND), instance, "main", MEDIA);
        let started = RtpenginePort::start(settings, &*net, 7).await;
        assert!(matches!(started, Err(StartError::Settings(_))), "{instance:?} was taken");
    }
}

#[tokio::test(start_paused = true)]
async fn a_list_limit_past_what_a_whole_list_holds_under_the_readers_bound_is_refused_at_start() {
    let net: Arc<dyn SignalingNetwork> = Arc::new(SimulatedSignalingNetwork::new(1));
    for (limit, taken) in [(u32::MAX, false), (4_091, false), (4_090, true)] {
        let mut settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
        settings.list_limit = limit;
        let started = RtpenginePort::start(settings, &*net, 7).await;
        let refused = matches!(started, Err(StartError::Settings(_)));
        assert_eq!(refused, !taken, "list limit {limit}");
    }
}

#[test]
fn an_unspecified_media_or_control_address_is_refused_ipv4_mapped_or_not() {
    let unspecified: [IpAddr; 3] =
        ["0.0.0.0", "::", "::ffff:0.0.0.0"].map(|ip| ip.parse().unwrap());
    let settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    assert_eq!(settings.refusal(), None);
    for ip in unspecified {
        let media = settings.clone().with_interface("edge", ip);
        assert!(media.refusal().is_some(), "media address {ip} taken");
        let control = Settings { control: (ip, 12000).into(), ..settings.clone() };
        assert!(control.refusal().is_some(), "control address {} taken", control.control);
    }
}
