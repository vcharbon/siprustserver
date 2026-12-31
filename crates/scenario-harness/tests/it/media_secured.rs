//! A party whose media the harness secures by SRTP
//! ([`Harness::secure_media`]): what crosses the wire is protected, and what
//! the run records, judges and hears is the plain packet above it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use layer_harness::TransportKind;
use media_harness::player::{PlayerConfig, SecuredMedia};
use media_harness::{classify, reference_clip, ClassifyOptions, ClipName};
use rtp_trace::Seen;
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use scenario_harness::{expect_failure, Harness};
use sip_clock::Clock;
use sip_net::{BindUdpOpts, SignalingNetwork, UdpEndpoint};
use sip_net_testkit::SimulatedSignalingNetwork;
use srtp::{MasterKey, Suite};

/// Carol's and Dave's media, and a relay outside the run (RFC 5737).
const CAROL: &str = "192.0.2.30:49170";
const DAVE: &str = "192.0.2.40:49170";
const RELAY: &str = "192.0.2.50:49170";

const SUITE: Suite = Suite::AeadAes128Gcm;

/// The media of a party that sends under the test key `sends` and hears
/// `hears`.
fn media(sends: u8, hears: u8) -> SecuredMedia {
    let key = |octet| MasterKey::new(SUITE, &[octet; 16], &[octet; 12]).unwrap();
    let media = SecuredMedia::new();
    media.send_under(key(sends)).unwrap();
    media.hear_under(key(hears)).unwrap();
    media
}

fn addr(party: &str) -> SocketAddr {
    party.parse().unwrap()
}

fn rtp(seq: u16) -> Vec<u8> {
    let header = RtpHeader {
        marker: false,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(160 * u32::from(seq)),
        ssrc: Ssrc::new(0x0c0a_0001),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = [0u8; 256];
    let len = header.write(&[0xd5; 160], &mut buf).unwrap();
    buf[..len].to_vec()
}

/// A run on the simulated fabric whose media goes outside its recording, and
/// a bare bind of the relay there.
async fn outside_run(name: &str) -> (Harness, Box<dyn UdpEndpoint>) {
    let fabric = Arc::new(SimulatedSignalingNetwork::new(1));
    let (clock, wait) = (Clock::test_at(0), Duration::from_secs(1));
    let net = fabric.clone();
    let h = Harness::with_network_and_clock(name, net, clock, TransportKind::Fake, wait);
    h.media_outside();
    let relay = fabric.bind_udp(BindUdpOpts::new(addr(RELAY), 16)).await.unwrap();
    (h, relay)
}

#[tokio::test(start_paused = true)]
async fn a_secured_player_exchanges_srtp_with_a_relay_and_the_trace_holds_plain_rtp() {
    let (h, relay) = outside_run("media-secured-player").await;
    h.secure_media(addr(CAROL), &media(1, 2));
    let of_relay = media(2, 1);
    let relay = of_relay.secure(relay);
    let carol = h.media_player("carol", CAROL).await;
    carol.send(&rtp(1), addr(RELAY)).await;
    h.advance(Duration::from_millis(10)).await;
    let taken = relay.try_recv().expect("the relay verifies what carol sent");
    assert_eq!(taken.raw[..], rtp(1));
    relay.send_to(&rtp(2), addr(CAROL)).await.unwrap();
    h.advance(Duration::from_millis(10)).await;
    assert_eq!(carol.packets_heard(), 1);
    drop(carol);
    let report = h.finish().await;
    let seen: Vec<Seen> = report.media().records().iter().map(|record| record.seen).collect();
    assert_eq!(seen, [Seen::of(&rtp(1)), Seen::of(&rtp(2))], "plain on the trace");
    assert_eq!((of_relay.counts().opened, of_relay.counts().refused), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn an_agents_media_is_secured_at_its_address() {
    let (h, relay) = outside_run("media-secured-agent").await;
    let of_alice = media(1, 2);
    h.secure_media("192.0.2.10:16384".parse().unwrap(), &of_alice);
    let relay = media(2, 1).secure(relay);
    let alice = h.agent("alice", "192.0.2.10:5060").await;
    let at = alice.media().bind().await;
    relay.send_to(&rtp(1), at).await.unwrap();
    h.advance(Duration::from_millis(10)).await;
    assert_eq!((of_alice.counts().opened, of_alice.counts().refused), (1, 0));
    assert_eq!(alice.media().heard().bytes, 172, "a plain packet, 16 octets shorter");
    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn two_secured_parties_talk_and_report_and_the_media_rules_pass() {
    let h = Harness::new("media-secured-both");
    let (of_carol, of_dave) = (media(1, 2), media(2, 1));
    h.secure_media(addr(CAROL), &of_carol);
    h.secure_media(addr(DAVE), &of_dave);
    let config =
        |at| PlayerConfig::for_address(addr(at)).with_reports(Duration::from_secs(1), "party");
    let carol = h.media_player_with_rtcp("carol", CAROL, config(CAROL)).await;
    let dave = h.media_player_with_rtcp("dave", DAVE, config(DAVE)).await;
    let plays = carol.say(reference_clip(ClipName::Alice), addr(DAVE));
    h.advance(Duration::from_secs(2)).await;
    plays.await.unwrap();
    carol.stop().await;
    h.advance(Duration::from_millis(500)).await;
    let heard = dave.stop().await;
    let matched = classify(&heard.pcm, &ClassifyOptions::default()).matched;
    assert_eq!((matched, heard.rtcp.goodbyes), (Some(ClipName::Alice), 1));
    let report = h.finish().await;
    assert_eq!(report.streams(&Default::default()).len(), 1, "one stream, sent and taken");
    assert_eq!(report.media_findings().iter().filter(|f| f.gates()).count(), 0);
    assert_eq!((of_carol.counts().protected, of_dave.counts().opened), (103, 103));
}

#[tokio::test(start_paused = true)]
async fn a_party_is_secured_only_before_its_bind() {
    let late = expect_failure(async {
        let h = Harness::new("media-secured-late");
        let _carol = h.media_player("carol", CAROL).await;
        h.secure_media(addr(CAROL), &media(1, 2));
    })
    .await;
    assert!(late.panic.contains("only before its media bind"), "{}", late.panic);
}
