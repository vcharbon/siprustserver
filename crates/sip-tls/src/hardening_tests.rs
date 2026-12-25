//! What each configuration built here turns off, whatever the library takes by
//! default.

use std::net::SocketAddr;

use sip_net::stream::PeerName;
use sip_tls_testkit::{Holder, Issued, TestAuthority, NOW};

use super::*;
use crate::policy::{NamedPeers, PeerEntry};

fn own(issued: &Issued) -> OwnCertificate {
    OwnCertificate::new(issued.chain.clone(), issued.key.clone_key())
}

/// A listener that knows a peer by its address and dials another.
fn serving(extended_master_secret_required: bool) -> Serving {
    let authority = TestAuthority::new("ours");
    let trusted = Authority::new("ours", vec![authority.certificate()]).expect("reads");
    let entry = PeerEntry { pattern: "*.boxes.example".to_string(), authority: None, peer: None };
    let trunk = Destination {
        place: SocketAddr::from(([192, 0, 2, 5], 5061)).into(),
        server_name: "sip.trunk.example".to_string(),
        peer: PeerName::new("trunk").expect("a name"),
        authorities: vec![trusted.clone()],
        own: None,
        stay_connected: false,
    };
    let listed = (IpAddr::from([192, 0, 2, 9]), PeerName::new("old").expect("a name"));
    let settings = TlsSettings {
        destinations: vec![trunk],
        without_certificate: vec![listed],
        extended_master_secret_required,
        ..TlsSettings::new(
            own(&authority.issue(&Holder::of(&["sip.here.example"]))),
            vec!["sip.here.example".to_string()],
            vec![trusted],
            Arc::new(NamedPeers::new(vec![entry])),
        )
    };
    settings
        .serving(&CertificateTime(sip_clock::Clock::test_at(NOW * 1_000)), (None, None))
        .expect("serves")
}

#[test]
fn each_configuration_is_hardened_the_same() {
    for required in [false, true] {
        let serving = serving(required);
        for config in [&serving.mutual, &serving.one_way] {
            assert_eq!(config.require_ems, required);
            assert_eq!((config.send_tls13_tickets, config.max_early_data_size), (0, 0));
            assert!(!config.send_half_rtt_data && !config.enable_secret_extraction);
            assert!(!config.session_storage.can_cache() && !config.ticketer.enabled());
            assert!(config.cert_compressors.is_empty() && config.cert_decompressors.is_empty());
        }
        let dialled = serving.destinations.first().expect("one");
        let config = &dialled.config;
        assert_eq!(config.require_ems, required);
        assert!(config.enable_sni && !config.enable_early_data && !config.enable_secret_extraction);
        assert!(config.cert_compressors.is_empty() && config.cert_decompressors.is_empty());
    }
}
