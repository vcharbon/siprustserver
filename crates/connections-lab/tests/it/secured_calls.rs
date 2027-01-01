//! Drawn calls whose parties talk under SRTP, their SIP over TLS, through a B2BUA whose
//! relay forwards what it cannot read.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{MediaRelay, NoticeAddress};
use connections_lab::node::{Places, Sends};
use media_anchor::RelayAnchor;
use media_relay_core::RelayConfig;
use sip_message::Transport;
use sip_net::RealSignalingNetwork;

use crate::lab::json_lines;
use crate::mixed_transports::drawn_among;

/// Calls answered, whose parties change their session or not.
const CELLS: &str =
    "win=sole,xfer=none,early=none,then=bye|reinvite|hold,end=caller-bye,talk=short";

fn relay(ip: &str) -> MediaRelay {
    let ip: IpAddr = ip.parse().expect("an address");
    let config = RelayConfig::new(ip, 32_000, 512, Duration::from_secs(30)).expect("a relay");
    let (relay, _) = media_relay::spawn(Arc::new(RealSignalingNetwork::new()), config);
    MediaRelay::new(Arc::new(RelayAnchor::new(relay, ip, "secured")), NoticeAddress::new("nowhere"))
}

/// The parties of each call hear each other whole under `suite`, the caller one the system
/// never connects to.
async fn assert_heard_under(net: u8, suite: &str) {
    let places = Places::on(net);
    let _node =
        places.node_relaying(Sends::to_bob(Transport::Tls), relay(&format!("127.0.{net}.5"))).await;
    let audio = places.dir.join("heard");
    let flags = format!(
        "--party-transport alice=tls --party-transport bob=tls --no-listen alice \
         --fuzz-rate signalling=0 --background-record-every 1 --fuzz-audio {} --fuzz-srtp caller={suite} \
         --fuzz-srtp called={suite} --message-records-whole --message-records {}",
        audio.display(),
        places.dir.join("messages.jsonl").display()
    );
    let ran = drawn_among(CELLS, "transparent", &places, places.tls, &flags).await;

    let verdicts = ran.verdicts();
    assert!(verdicts.len() >= 60, "{suite}: {} calls placed", verdicts.len());
    assert!(verdicts.values().all(|one| one.starts_with("ok:")), "{suite}: {verdicts:?}");
    let heard = std::fs::read_to_string(audio.join("audio.jsonl")).expect("what was heard");
    let heard = json_lines(&heard);
    assert_eq!(heard.len(), verdicts.len(), "{suite}: each call talks");
    for call in &heard {
        assert_eq!(
            (&call["talked"], &call["findings"]),
            (&true.into(), &serde_json::json!([])),
            "{call}"
        );
    }
    let messages = std::fs::read_to_string(places.dir.join("messages.jsonl")).expect("messages");
    assert!(messages.contains(&format!(" {suite} inline:")) && messages.contains("RTP/SAVP"));
    assert!(!messages.contains("RTP/AVP"), "{suite}: a stream in clear");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "slow lane: real clock >= 1 s"]
async fn parties_of_drawn_calls_hear_each_other_under_each_suite() {
    tokio::join!(
        assert_heard_under(106, "AEAD_AES_256_GCM"),
        assert_heard_under(107, "AEAD_AES_128_GCM"),
        assert_heard_under(109, "AES_CM_128_HMAC_SHA1_80"),
    );
}
