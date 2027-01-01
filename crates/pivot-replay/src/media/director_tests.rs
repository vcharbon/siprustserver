use super::*;

use std::collections::BTreeSet;

use media_harness::player::Codec;
use pivot_schema::media::StreamRtcp;
use scenario_harness::AgentBinder;

use crate::media::fold::tests::{answer, bye, invite, sdp, Event};
use crate::media::plan::Played;

/// Leg A playing the fixture's stream 0 for `span_ms`, whose capture
/// shows `reports` RTCP compounds `p50_ms` apart.
fn reporting(span_ms: u64, reports: u64, p50_ms: u64) -> LegPlan {
    let mut stream = crate::media::figures::tests::document().media.unwrap().streams.remove(0);
    stream.span_us = span_ms * 1000;
    stream.rtcp = Some(StreamRtcp { packets: reports, interval_us_p50: Some(p50_ms * 1000) });
    LegPlan {
        leg: "A".into(),
        plays: vec![Played { index: 0, stream, codec: Codec::Pcmu, ptime_ms: 20 }],
        unplayed: Vec::new(),
        reference: Default::default(),
        sockets: Vec::new(),
        clean_numbering: false,
        path: Default::default(),
        opening: None,
        seed: None,
        srtp: None,
    }
}

fn interval_of(plan: &LegPlan) -> Option<Duration> {
    let local: SocketAddr = "127.0.0.2:40000".parse().unwrap();
    config(plan, None, local, false).stream.reports.map(|reports| reports.interval)
}

fn limit_of(plan: &LegPlan) -> Option<u64> {
    let local: SocketAddr = "127.0.0.2:40000".parse().unwrap();
    config(plan, None, local, false).stream.reports.and_then(|reports| reports.limit)
}

/// A director of one leg, A, whose endpoint is bound at `local` on `net`,
/// taping what it hears where `taping`.
async fn director_at(
    net: &sip_net_testkit::SimulatedSignalingNetwork,
    local: SocketAddr,
    taping: bool,
) -> Director {
    director_of(net, local, crate::media::fold::tests::fold(0).plan().clone(), taping).await
}

/// A director of one leg, A, following `plan`, whose endpoint is bound at
/// `local` on `net`, and at the port above for RTCP where `plan` reports,
/// taping what it hears where `taping`.
async fn director_of(
    net: &sip_net_testkit::SimulatedSignalingNetwork,
    local: SocketAddr,
    plan: LegPlan,
    taping: bool,
) -> Director {
    use sip_net::{BindUdpOpts, SignalingNetwork};

    let config = config(&plan, None, local, taping);
    let rtp = net.bind_udp(BindUdpOpts::new(local, 1024)).await.unwrap();
    let player = if config.stream.reports.is_some() {
        let above = SocketAddr::new(local.ip(), local.port() + 1);
        let rtcp = net.bind_udp(BindUdpOpts::new(above, 1024)).await.unwrap();
        Player::with_rtcp(rtp, rtcp, config)
    } else {
        Player::new(rtp, config)
    }
    .unwrap();
    let (_, voice) = voice::of_leg(0);
    let own = Socket { name: None, stranger: false, local, then: Vec::new(), player: Some(player) };
    let leg = Leg {
        at: 0,
        ends: Ends::of("A", None, &Clock::test_at(0)),
        stated_ip: local.ip(),
        crossing: Arc::new(Crossing::new(&LegPath::default())),
        sockets: Mutex::new(vec![own]),
        book: Mutex::default(),
        begun_ms: Mutex::default(),
        local,
        streams: Vec::new(),
        _spares: Vec::new(),
        voice,
        fold: Mutex::new(LegFold::new(plan)),
        plays: Mutex::default(),
    };
    let legs = BTreeMap::from([("A".into(), Arc::new(leg))]);
    let inner = Inner { clock: Clock::test_at(0), legs, taping };
    Director { inner: Arc::new(inner), next_port: 0 }
}

#[test]
fn the_report_interval_is_the_stream_s_span_over_its_reports_never_under_rfc_3550_s_5_s() {
    assert_eq!(
        interval_of(&reporting(600, 2, 51)),
        Some(Duration::from_secs(5)),
        "two 51 ms apart"
    );
    assert_eq!(interval_of(&reporting(60_000, 4, 3000)), Some(Duration::from_secs(15)));
    assert_eq!(interval_of(&reporting(20_000, 1, 0)), Some(Duration::from_secs(20)));
}

#[test]
fn an_endpoint_sends_at_most_the_reports_its_stream_s_capture_shows() {
    assert_eq!(limit_of(&reporting(600, 2, 51)), Some(2), "too short for one period");
    assert_eq!(limit_of(&reporting(60_000, 4, 3000)), Some(4));
}

#[tokio::test(start_paused = true)]
async fn finish_counts_the_packets_each_play_withheld_through_its_fold_s_acts() {
    use crate::media::fold::tests::message;

    let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
    let local: SocketAddr = "192.0.2.10:40000".parse().unwrap();
    let director = director_at(&net, local, false).await;
    let tap = director.tap();
    let pause = |ms| tokio::time::sleep(Duration::from_millis(ms));

    tap.datagram("A", Dir::Out, &invite(1, false, &sdp("192.0.2.10:40000", "0", "")));
    let answered = message("SIP/2.0 200 OK", "1 INVITE", true, &sdp("192.0.2.1:30000", "0", ""));
    tap.datagram("A", Dir::In, &answered);
    tap.step("A", "s5");
    pause(200).await;
    tap.datagram("A", Dir::Out, &invite(2, true, &sdp("192.0.2.10:40000", "0", "a=inactive\r\n")));
    pause(200).await;
    tap.datagram("A", Dir::In, &message("SIP/2.0 488 Not Acceptable Here", "2 INVITE", true, ""));
    pause(1000).await;

    let runs = director.finish().await;
    let withheld: Vec<u64> = runs[0]
        .starts
        .iter()
        .filter_map(|start| match start {
            Start::Played { withheld, .. } => Some(*withheld),
            _ => None,
        })
        .collect();
    assert_eq!(withheld, [10], "200 ms closed at a 20 ms packet time");
}

/// The PCMU packet `seq` of source 7 at timestamp `160 * seq`, its payload
/// 160 octets of `octet`.
fn pcmu(seq: u16, octet: u8) -> Vec<u8> {
    use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};

    let header = RtpHeader {
        marker: false,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(160 * u32::from(seq)),
        ssrc: Ssrc::new(7),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = vec![0; 12 + 160];
    header.write(&[octet; 160], &mut buf).unwrap();
    buf
}

#[tokio::test(start_paused = true)]
async fn finish_hands_back_what_an_endpoint_heard_where_it_tapes_and_nothing_where_it_does_not() {
    use sip_net::{BindUdpOpts, SignalingNetwork};

    for taping in [true, false] {
        let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
        let local: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let director = director_at(&net, local, taping).await;
        let far = net.bind_udp(BindUdpOpts::new("192.0.2.1:30000".parse().unwrap(), 1024));
        let far = far.await.unwrap();
        for seq in [1, 2] {
            far.send_to(&pcmu(seq, 0x80), local).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let runs = director.finish().await;
        let taped: Vec<(u32, u16, u32, usize)> = runs[0]
            .tape
            .packets
            .iter()
            .map(|p| (p.ssrc.get(), p.seq.get(), p.timestamp.get(), p.samples.len()))
            .collect();
        let want = if taping { vec![(7, 1, 160, 160), (7, 2, 320, 160)] } else { Vec::new() };
        assert_eq!(taped, want, "taping: {taping}");
        assert_eq!(runs[0].voice, Voice::Synthetic, "the source of what the leg said");
    }
}

#[test]
fn an_endpoint_whose_stream_s_capture_shows_no_report_sends_none() {
    let silent = reporting(20_000, 0, 0);
    assert_eq!((interval_of(&silent), limit_of(&silent)), (None, None));
}

/// Leg A's endpoint, its stream showing one RTCP report and so sending it
/// 5 s after the endpoint is bound, in a call the system answers at once
/// and ends by a BYE at `bye_ms`: the datagrams that reached the system's
/// RTCP port by 6 s.
async fn reports_reaching_the_system(bye_ms: u64) -> usize {
    system_rtcp_after(vec![
        Event::Out(0, invite(1, false, &sdp(ENDPOINT_RTP, "0", ""))),
        Event::In(0, answer(200, "1 INVITE", &sdp(SYSTEM_RTP, "0", ""))),
        Event::Step(0, "s5"),
        Event::In(bye_ms, bye()),
    ])
    .await
}

const ENDPOINT_RTP: &str = "192.0.2.10:40000";
const SYSTEM_RTP: &str = "192.0.2.1:30000";
const SYSTEM_RTCP: &str = "192.0.2.1:30001";

/// Leg A's endpoint, its stream showing one RTCP report and so sending it
/// 5 s after the endpoint is bound, told `events` each at its instant: the
/// datagrams that reached the system's RTCP port by 6 s.
async fn system_rtcp_after(events: Vec<Event>) -> usize {
    use sip_net::{BindUdpOpts, SignalingNetwork};

    let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
    let mut plan = crate::media::fold::tests::fold(0).plan().clone();
    plan.plays[0].stream.rtcp = Some(StreamRtcp { packets: 1, interval_us_p50: None });
    let director = director_of(&net, ENDPOINT_RTP.parse().unwrap(), plan, false).await;
    let system_rtcp = net.bind_udp(BindUdpOpts::new(SYSTEM_RTCP.parse().unwrap(), 1024));
    let system_rtcp = system_rtcp.await.unwrap();
    let tap = director.tap();

    let mut now_ms = 0;
    for event in events {
        let at_ms = match &event {
            Event::Out(at, _) | Event::In(at, _) | Event::Step(at, _) => *at,
        };
        tokio::time::sleep(Duration::from_millis(at_ms - now_ms)).await;
        now_ms = at_ms;
        match event {
            Event::Out(_, wire) => tap.datagram("A", Dir::Out, &wire),
            Event::In(_, wire) => tap.datagram("A", Dir::In, &wire),
            Event::Step(_, step) => tap.step("A", step),
        }
    }
    tokio::time::sleep(Duration::from_millis(6000 - now_ms)).await;

    let reached = system_rtcp.peek_queued().len();
    director.finish().await;
    reached
}

/// RFC 3261 §9.1, §15: the failure final to the initial INVITE ends the
/// early session its 183 started, and the endpoint reports on it no more.
#[tokio::test(start_paused = true)]
async fn an_endpoint_sends_no_report_once_a_failure_final_ended_its_early_session() {
    let reached = system_rtcp_after(vec![
        Event::Out(0, invite(1, false, &sdp(ENDPOINT_RTP, "0", ""))),
        Event::In(0, answer(183, "1 INVITE", &sdp(SYSTEM_RTP, "0", ""))),
        Event::Step(0, "s5"),
        Event::In(1000, answer(486, "1 INVITE", "")),
    ])
    .await;
    assert_eq!(reached, 0, "the report due after the 486");
}

/// RFC 3261 §22.2: the INVITE again after a challenge to the initial one,
/// answered, starts a session the endpoint reports on.
#[tokio::test(start_paused = true)]
async fn an_endpoint_reports_again_on_the_session_the_invite_again_after_a_refusal_started() {
    let reached = system_rtcp_after(vec![
        Event::Out(0, invite(1, false, &sdp(ENDPOINT_RTP, "0", ""))),
        Event::In(0, answer(183, "1 INVITE", &sdp(SYSTEM_RTP, "0", ""))),
        Event::Step(0, "s5"),
        Event::In(1000, answer(407, "1 INVITE", "")),
        Event::Out(1100, invite(2, false, &sdp(ENDPOINT_RTP, "0", ""))),
        Event::In(1200, answer(200, "2 INVITE", &sdp(SYSTEM_RTP, "0", ""))),
    ])
    .await;
    assert_eq!(reached, 1, "the report due in the session the 200 started");
}

/// RFC 3550 §6: an endpoint reports on a session while it is in it, and the
/// session of a leg ends with its dialog (RFC 3261 §15).
#[tokio::test(start_paused = true)]
async fn an_endpoint_sends_its_reports_while_its_dialog_lasts_and_none_once_it_ended() {
    assert_eq!(reports_reaching_the_system(5500).await, 1, "the report due in the call");
    assert_eq!(reports_reaching_the_system(1000).await, 0, "the report due after the BYE");
}

/// A first stream stating two port pairs (`m=audio P/2`, RFC 4566 §5.14)
/// holds both, the second right above the first, and the next stream starts
/// past them.
#[tokio::test(start_paused = true)]
async fn a_first_stream_of_two_port_pairs_holds_both() {
    use sip_net::{BindUdpOpts, SignalingNetwork};

    let net = Arc::new(sip_net_testkit::SimulatedSignalingNetwork::new(1));
    let binder = AgentBinder::with_network(
        net.clone(),
        Clock::test_at(0),
        layer_harness::TransportKind::Fake,
        Duration::from_secs(1),
        false,
    );
    let ip: IpAddr = "192.0.2.10".parse().unwrap();
    let ip_of = BTreeMap::from([("A".to_string(), ip)]);
    let booked = BTreeMap::from([("A".to_string(), vec![2, 1])]);
    let plans = vec![crate::media::fold::tests::fold(0).plan().clone()];
    let director = Director::bind(&binder, plans, &ip_of, 40000, &booked, Clock::test_at(0), false)
        .await
        .expect("a director");

    let booking = director.booking("192.0.2.10");
    assert_eq!((booking.port("A", 0, 2), booking.port("A", 1, 1)), (Some(40000), Some(40004)));
    for held in 40000..40006 {
        let again = net.bind_udp(BindUdpOpts::new(SocketAddr::new(ip, held), 16)).await;
        assert!(again.is_err(), "port {held} is not held");
    }
}

/// Two cells' directors on one network and one IP, from one base, each leg
/// A stating two streams: the four ports their bookings write are distinct,
/// each RTP port and the RTCP port above it held while the directors live;
/// a third stream, held no port, is handed none.
#[tokio::test(start_paused = true)]
async fn two_directors_from_one_base_write_four_distinct_ports_each_one_they_hold() {
    use sip_net::{BindUdpOpts, SignalingNetwork};

    let net = Arc::new(sip_net_testkit::SimulatedSignalingNetwork::new(1));
    let binder = AgentBinder::with_network(
        net.clone(),
        Clock::test_at(0),
        layer_harness::TransportKind::Fake,
        Duration::from_secs(1),
        false,
    );
    let ip: IpAddr = "192.0.2.10".parse().unwrap();
    let ip_of = BTreeMap::from([("A".to_string(), ip)]);
    let booked = BTreeMap::from([("A".to_string(), vec![1, 1])]);
    let mut directors = Vec::new();
    for _ in 0..2 {
        let plans = vec![crate::media::fold::tests::fold(0).plan().clone()];
        let director =
            Director::bind(&binder, plans, &ip_of, 40000, &booked, Clock::test_at(0), false)
                .await
                .expect("a director");
        directors.push(director);
    }

    let mut ports = BTreeSet::new();
    for director in &directors {
        let booking = director.booking("192.0.2.10");
        for index in 0..2 {
            let port = booking.port("A", index, 1).expect("a port held for the stream");
            assert!(ports.insert(port), "port {port} written twice: {ports:?}");
            for held in [port, port + 1] {
                let again = net.bind_udp(BindUdpOpts::new(SocketAddr::new(ip, held), 16)).await;
                assert!(again.is_err(), "port {held} is not held");
            }
        }
        assert_eq!(booking.port("A", 2, 1), None);
    }
    assert_eq!(ports.len(), 4);
}
