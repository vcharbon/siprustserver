//! Who this side takes for the peer it connects to.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ResolvesServerCert, ServerConfig};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{DistinguishedName, Error, HandshakeKind, SupportedProtocolVersion};
use sip_net::stream::{ByteStream, Ends, Insecure, Secured, Securing};
use sip_tls::{Authority, Destination, SettingsRefused, Tls, TlsSettings};
use sip_tls_testkit::{Holder, Issued, TestAuthority, DAY, NOW};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

use crate::setup::*;

pub const TRUNK: &str = "sip.trunk.example";

pub fn trunk(carriers: &TestAuthority) -> Destination {
    Destination {
        place: at(5).into(),
        server_name: TRUNK.to_string(),
        peer: name("trunk"),
        authorities: vec![trusted("carriers", carriers)],
        own: None,
        stay_connected: false,
    }
}

fn dialler(world: &World, carriers: &TestAuthority) -> Tls {
    let mut settings = world.settings();
    settings.destinations = vec![trunk(carriers)];
    Tls::new(&settings, clock()).expect("serves")
}

/// Keeps what the client shows, whatever it is.
#[derive(Debug)]
struct AnyClient;

impl ClientCertVerifier for AnyClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        let algorithms = default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, &algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        let algorithms = default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// A server that shows `chain` with `key`, which may not be its own.
pub fn server(
    chain: &Issued,
    key: &Issued,
    versions: &[&'static SupportedProtocolVersion],
) -> ServerConfig {
    let provider = default_provider();
    let key = provider.key_provider.load_private_key(key.key.clone_key()).expect("a key");
    let shown = SingleCertAndKey::from(CertifiedKey::new(chain.chain.clone(), key));
    let shown: Arc<dyn ResolvesServerCert> = Arc::new(shown);
    ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .expect("versions")
        .with_client_cert_verifier(Arc::new(AnyClient))
        .with_cert_resolver(shown)
}

/// What `tls` makes of `server`, dialled at `to` for the first peer expected there,
/// and the certificate it showed.
pub async fn dialled(
    tls: &Tls,
    to: u8,
    server: ServerConfig,
) -> (Result<Secured, Insecure>, Option<CertificateDer<'static>>) {
    let expected = tls.expected(at(to)).into_iter().next().unwrap_or_else(|| name("trunk"));
    dialled_for(tls, (to, expected.as_str()), server).await
}

/// [`dialled`], for the peer it names.
async fn dialled_for(
    tls: &Tls,
    (to, peer): (u8, &str),
    server: ServerConfig,
) -> (Result<Secured, Insecure>, Option<CertificateDer<'static>>) {
    let (near, far) = duplex(64 * 1024);
    let near: ByteStream = Box::new(near);
    let ends = Ends { local: at(1), peer: at(to) };
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let peer = name(peer);
    let (secured, accepted) = tokio::join!(tls.connect(near, ends, &peer), acceptor.accept(far));
    let shown = accepted.ok().and_then(|stream| {
        stream.get_ref().1.peer_certificates().and_then(|chain| chain.first().cloned())
    });
    (secured, shown)
}

#[tokio::test]
async fn the_peer_dialled_proves_the_configured_name_and_sees_this_sides_certificate() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let tls = dialler(&world, &carriers);
    let issued = carriers.issue(&Holder::of(&[TRUNK]));
    for versions in [V13, V12] {
        let (secured, shown) = dialled(&tls, 5, server(&issued, &issued, versions)).await;
        let peer = secured.expect("secured").peer;
        assert_eq!(peer.name.as_str(), "trunk");
        assert_eq!(peer.certificate.expect("a certificate").names, [TRUNK]);
        assert!(shown.is_some());
    }
    assert_eq!(tls.expected(at(5)), [name("trunk")]);
    assert_eq!(tls.expected(at(6)), []);
}

#[tokio::test]
async fn an_address_not_configured_is_refused_before_a_byte_is_written() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let (near, far) = duplex(64 * 1024);
    let ends = Ends { local: at(1), peer: at(6) };
    let refused = dialler(&world, &carriers).connect(Box::new(near), ends, &name("trunk")).await;
    assert_eq!(refused.err(), Some(Insecure::Unnamed));
    let mut far = far;
    let mut sent = Vec::new();
    far.read_to_end(&mut sent).await.expect("closed");
    assert!(sent.is_empty());
}

#[tokio::test]
async fn a_server_that_is_not_the_configured_one_is_refused() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let tls = dialler(&world, &carriers);
    let right = Holder::of(&[TRUNK]);
    let past = Holder { dates: (NOW - 9 * DAY, NOW - 60), ..right.clone() };
    for (issued, reason) in [
        (carriers.issue(&Holder::of(&["sip.other.example"])), Insecure::Unnamed),
        (carriers.issue(&past), Insecure::Dates),
        (TestAuthority::new("carriers").issue(&right), Insecure::Untrusted),
        (world.customers.issue(&right), Insecure::Untrusted),
    ] {
        for versions in [V13, V12] {
            let (secured, shown) = dialled(&tls, 5, server(&issued, &issued, versions)).await;
            assert_eq!(secured.err(), Some(reason));
            assert_eq!(shown, None, "it is not told who dials");
        }
    }
    let (stolen, thief) = (carriers.issue(&right), carriers.issue(&right));
    for versions in [V13, V12] {
        let refused = dialled(&tls, 5, server(&stolen, &thief, versions)).await.0.err();
        assert_eq!(refused, Some(Insecure::KeyNotProven));
    }
}

#[tokio::test]
async fn a_destination_may_be_shown_a_certificate_of_its_own() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let for_trunk = carriers.issue(&Holder::of(&["us.trunk.example"]));
    let mut settings = world.settings();
    settings.destinations = vec![Destination { own: Some(own(&for_trunk)), ..trunk(&carriers) }];
    let tls = Tls::new(&settings, clock()).expect("serves");
    let issued = carriers.issue(&Holder::of(&[TRUNK]));
    let (_, shown) = dialled(&tls, 5, server(&issued, &issued, V13)).await;
    assert_eq!(shown.as_ref(), for_trunk.chain.first());

    settings.destinations = vec![Destination { authorities: Vec::new(), ..trunk(&carriers) }];
    let refused = Tls::new(&settings, clock()).err();
    assert_eq!(refused, Some(SettingsRefused::NoAuthority));
}

/// Each address has its own peer: one configured peer is not another.
#[tokio::test]
async fn a_configured_peer_is_not_taken_for_another() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let second = Destination {
        place: at(6).into(),
        server_name: "sip.second.example".to_string(),
        peer: name("second"),
        ..trunk(&carriers)
    };
    let mut settings = world.settings();
    settings.destinations = vec![trunk(&carriers), second];
    let tls = Tls::new(&settings, clock()).expect("serves");
    let (one, other) = (
        carriers.issue(&Holder::of(&[TRUNK])),
        carriers.issue(&Holder::of(&["sip.second.example"])),
    );
    for (to, shows, expected) in [
        (5, &one, Ok("trunk")),
        (6, &other, Ok("second")),
        (5, &other, Err(())),
        (6, &one, Err(())),
    ] {
        let secured = dialled(&tls, to, server(shows, shows, V13)).await.0;
        let named = secured.as_ref().map(|s| s.peer.name.as_str()).map_err(|_| ());
        assert_eq!(named, expected, "{to}");
    }
}

/// Two peers behind one address are dialled by name, each held to its own server
/// name and its own authorities: neither passes for the other there.
#[tokio::test]
async fn each_of_two_peers_at_one_address_is_held_to_its_own_name_and_authorities() {
    let world = World::new();
    let (carriers, others) = (TestAuthority::new("carriers"), TestAuthority::new("others"));
    let second = Destination {
        server_name: "sip.second.example".to_string(),
        peer: name("second"),
        ..trunk(&others)
    };
    let mut settings = world.settings();
    settings.destinations = vec![trunk(&carriers), second.clone()];
    let tls = Tls::new(&settings, clock()).expect("serves");
    let there = tls.expected(at(5));
    assert_eq!(Vec::from_iter(there.iter().map(|peer| peer.as_str())), ["trunk", "second"]);
    let one = carriers.issue(&Holder::of(&[TRUNK]));
    let other = others.issue(&Holder::of(&["sip.second.example"]));
    let forged =
        [carriers.issue(&Holder::of(&["sip.second.example"])), others.issue(&Holder::of(&[TRUNK]))];
    for (asked, shows, accepted) in [
        ("trunk", &one, true),
        ("second", &other, true),
        ("trunk", &other, false),
        ("second", &one, false),
        ("second", &forged[0], false),
        ("trunk", &forged[1], false),
        ("third", &one, false),
    ] {
        let secured = dialled_for(&tls, (5, asked), server(shows, shows, V13)).await.0;
        let named = secured.as_ref().map(|s| s.peer.name.as_str()).map_err(|_| ());
        assert_eq!(named, if accepted { Ok(asked) } else { Err(()) }, "{asked}");
    }

    settings.destinations.push(second);
    let refused = Tls::new(&settings, clock()).err().expect("refused").to_string();
    assert!(refused.contains("second is stated twice"), "{refused}");
}

#[tokio::test]
async fn a_server_is_judged_as_a_peer_that_connects_is() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let right = Holder::of(&[TRUNK]);
    let mut padded = carriers.issue(&right);
    let padding = (0..5).map(|n| carriers.subordinate(&format!("s{n}")).certificate());
    padded.chain.extend(padding);
    let tls = dialler(&world, &carriers);
    let refused = dialled(&tls, 5, server(&padded, &padded, V13)).await.0.err();
    assert_eq!(refused, Some(Insecure::ChainTooLong));
    padded.chain.pop();
    assert!(dialled(&tls, 5, server(&padded, &padded, V13)).await.0.is_ok());
}

#[tokio::test(start_paused = true)]
async fn an_open_connection_to_a_server_is_judged_again() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let shows = carriers.issue(&Holder::of(&[TRUNK]));
    let to = |change: fn(&mut Destination)| {
        let mut destination = trunk(&carriers);
        change(&mut destination);
        TlsSettings { destinations: vec![destination], ..world.settings() }
    };
    for (what, settings, cut) in [
        ("nothing changed", to(|_| {}), false),
        ("another server", to(|to| to.server_name = "sip.other.example".to_string()), true),
        ("another peer", to(|to| to.peer = name("another")), true),
        ("another address", to(|to| to.place = at(6).into()), true),
    ] {
        let tls = dialler(&world, &carriers);
        let open = dialled(&tls, 5, server(&shows, &shows, V13)).await.0.expect("secured");
        tls.replace(&settings).expect("serves");
        let ended = tokio::time::timeout(Duration::from_secs(7_200), open.unfit).await.is_ok();
        assert_eq!(ended, cut, "{what}");
    }
}

/// A resumed connection would not show the server's certificate again.
#[tokio::test]
async fn each_connection_to_a_server_is_a_full_handshake() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let (tls, shows) = (dialler(&world, &carriers), carriers.issue(&Holder::of(&[TRUNK])));
    for versions in [V13, V12] {
        let acceptor = TlsAcceptor::from(Arc::new(server(&shows, &shows, versions)));
        for _ in 0..3 {
            let (near, far) = duplex(64 * 1024);
            let ends = Ends { local: at(1), peer: at(5) };
            let trunk = name("trunk");
            let connecting = tls.connect(Box::new(near), ends, &trunk);
            let (secured, accepted) = tokio::join!(connecting, acceptor.accept(far));
            let (mut secured, mut there) = (secured.expect("secured"), accepted.expect("accepts"));
            there.write_all(b"x").await.expect("writes");
            there.flush().await.expect("flushes");
            secured.stream.read_u8().await.expect("reads");
            assert_eq!(there.get_ref().1.handshake_kind(), Some(HandshakeKind::Full));
        }
    }
}

#[tokio::test]
async fn an_address_written_as_ipv6_is_the_same_destination() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let mapped: SocketAddr = "[::ffff:192.0.2.5]:5061".parse().expect("an address");
    let destination = Destination { place: mapped.into(), ..trunk(&carriers) };
    let settings = TlsSettings { destinations: vec![destination], ..world.settings() };
    for tls in [Tls::new(&settings, clock()).expect("serves"), dialler(&world, &carriers)] {
        assert_eq!(tls.expected(at(5)), [name("trunk")]);
        assert_eq!(tls.expected(mapped), [name("trunk")]);
    }
}

#[test]
fn a_destination_that_cannot_serve_is_refused() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let past = Holder { dates: (NOW - 9 * DAY, NOW - 60), ..Holder::of(&["us.trunk.example"]) };
    let ended = Destination { own: Some(own(&carriers.issue(&past))), ..trunk(&carriers) };
    let again = trusted("again", &carriers);
    let twice = Destination {
        authorities: vec![trusted("carriers", &carriers), again],
        ..trunk(&carriers)
    };
    for refused in [ended, twice] {
        let settings = TlsSettings { destinations: vec![refused], ..world.settings() };
        assert!(Tls::new(&settings, clock()).is_err());
    }
}

/// Its revocations would be looked for under one label and not under the other.
#[test]
fn an_authority_has_one_label_whoever_opens_the_connection() {
    let world = World::new();
    let again = world.customers.certified_again("customers");
    let labelled = |label, certificate| {
        let authorities = vec![Authority::new(label, vec![certificate]).expect("reads")];
        let destinations = vec![Destination { authorities, ..trunk(&world.customers) }];
        let settings = TlsSettings { destinations, ..world.settings() };
        Tls::new(&settings, clock()).map(drop)
    };
    assert!(labelled("customers", world.customers.certificate()).is_ok());
    for certificate in [world.customers.certificate(), again] {
        let refused = labelled("carriers", certificate);
        assert!(matches!(refused, Err(SettingsRefused::SameAuthority(_))), "{refused:?}");
    }
}
