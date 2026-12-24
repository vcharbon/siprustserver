use std::net::SocketAddr;

use call::{Call, CallBodyCodec, MsgpackCodec};

use super::NewCallOrigin;
use crate::config_generation::{pin, ConfigGenerationId};

/// A call built from `invite("origin")`, whose Via names 10.0.0.9:5060,
/// received from `src`.
fn received_from(src: SocketAddr) -> Call {
    let config = crate::config::B2buaConfig::default();
    let mut ids = sip_ids::TurnIds::fixed(1);
    let invite = crate::test_call::invite("origin");
    crate::initial_invite::build_initial_call(&invite, src, &config, &mut ids, 0)
}

fn through_the_codec(call: &Call) -> Call {
    let codec = MsgpackCodec::new();
    codec.decode(&codec.encode(call).unwrap()).unwrap()
}

/// The source is the packet's, not the host the Via's sent-by names, and the
/// record carries it whole: a node that decodes the record reads the same.
#[test]
fn the_origin_states_the_packets_source_through_the_record() {
    let src = SocketAddr::from(([192, 0, 2, 10], 5070));
    let mut call = received_from(src);
    pin(&mut call, ConfigGenerationId(7));

    let peer = Box::new(call::AuthenticatedPeer {
        name: "carrier".into(),
        certificate: Some(call::CertificateFacts::new(
            vec!["customers".into()],
            &["sip.carrier.example.com".into()],
            &[0x30, 0],
            &[7],
            &[9; 32],
        )),
        from: src,
        reached: SocketAddr::from(([192, 0, 2, 20], 5061)),
        tls: "1.3".into(),
    });
    call.caller_peer = Some(peer.clone());

    let expected = NewCallOrigin {
        generation: Some(ConfigGenerationId(7)),
        source: Some(src),
        home: None,
        peer: Some(peer),
    };
    assert_eq!(NewCallOrigin::of(&call), expected);
    assert_eq!(NewCallOrigin::of(&through_the_codec(&call)), expected, "read on another node");
}

/// An IPv4-mapped IPv6 source is stated as its IPv4 address.
#[test]
fn an_ipv4_mapped_source_is_stated_as_its_ipv4_address() {
    let mapped: SocketAddr = "[::ffff:192.0.2.10]:5060".parse().unwrap();
    let origin = NewCallOrigin::of(&received_from(mapped));
    assert_eq!(origin.source, Some(SocketAddr::from(([192, 0, 2, 10], 5060))));
    assert_eq!(origin.generation, None, "no pin");
}

/// An IPv6 source reads back as itself.
#[test]
fn an_ipv6_source_reads_back() {
    let v6: SocketAddr = "[2001:db8::10]:5060".parse().unwrap();
    assert_eq!(NewCallOrigin::of(&received_from(v6)).source, Some(v6));
}

/// A record whose a-leg source is no IP address states no source.
#[test]
fn a_source_that_is_no_address_states_none() {
    let mut call = received_from(SocketAddr::from(([192, 0, 2, 10], 5060)));
    call.a_leg.source.address = "caller.example.com".into();
    assert_eq!(NewCallOrigin::of(&call).source, None);
}
