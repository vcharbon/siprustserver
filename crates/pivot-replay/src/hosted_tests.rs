use std::net::IpAddr;
use std::path::Path;

use super::*;
use crate::spec::KeepAudio;

/// A hosted lane at `ingress` taking the called side at `called_side`.
fn lane<'a>(overlay: &'a RunOverlay, ingress: &str, called_side: Option<&str>) -> HostedLane<'a> {
    HostedLane {
        name: "two-sided",
        out_dir: Path::new("cell"),
        overlay,
        ingress: ingress.parse().expect("an address"),
        called_side: called_side.map(|side| side.parse().expect("an address")),
        metrics: None,
        egress_endpoint: "callee",
        sdp: SdpPlane::default(),
        rtp_base: 0,
        media_replay: MediaReplay::default(),
        audio: AudioKeeping { level: KeepAudio::None, max_bytes: 0 },
        judging: MediaJudging::default(),
        srtp: Default::default(),
        domain: "",
        trunk: "",
        multiplexed: None,
        hangup: Default::default(),
        on_call_state: None,
    }
}

fn ips(text: &[&str]) -> Vec<IpAddr> {
    text.iter().map(|ip| ip.parse().expect("an IP")).collect()
}

#[test]
fn the_preflight_probes_the_called_sides_host_beside_the_ingress() {
    let overlay = RunOverlay::default();
    let two_sided = lane(&overlay, "192.0.2.10:5060", Some("198.51.100.20:5060"));
    assert_eq!(two_sided.sut_hosts(), ips(&["192.0.2.10", "198.51.100.20"]));
}

#[test]
fn a_system_of_one_address_has_its_ingress_probed_alone() {
    let overlay = RunOverlay::default();
    assert_eq!(lane(&overlay, "192.0.2.10:5060", None).sut_hosts(), ips(&["192.0.2.10"]));
}
