//! Who this side takes for the peer it connects to.

use std::sync::Arc;

use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ResolvesServerCert, ServerConfig};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{DistinguishedName, Error, SupportedProtocolVersion};
use sip_net::stream::{ByteStream, Ends, Insecure, Secured, Securing};
use sip_tls::{Destination, SettingsRefused, Tls};
use sip_tls_testkit::{Holder, Issued, TestAuthority, DAY, NOW};
use tokio::io::duplex;
use tokio_rustls::TlsAcceptor;

use crate::setup::*;

const TRUNK: &str = "sip.trunk.example";

fn trunk(carriers: &TestAuthority) -> Destination {
    Destination {
        address: at(5),
        server_name: TRUNK.to_string(),
        peer: name("trunk"),
        authorities: vec![trusted("carriers", carriers)],
        own: None,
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
fn server(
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

/// What `tls` makes of `server`, dialled at `to`, and the certificate it showed.
async fn dialled(
    tls: &Tls,
    to: u8,
    server: ServerConfig,
) -> (Result<Secured, Insecure>, Option<CertificateDer<'static>>) {
    let (near, far) = duplex(64 * 1024);
    let near: ByteStream = Box::new(near);
    let ends = Ends { local: at(1), peer: at(to) };
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let (secured, accepted) = tokio::join!(tls.connect(near, ends), acceptor.accept(far));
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
    assert_eq!(tls.expected(at(5)), Some(name("trunk")));
    assert_eq!(tls.expected(at(6)), None);
}

#[tokio::test]
async fn an_address_not_configured_is_refused_before_a_byte_is_written() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let (near, far) = duplex(64 * 1024);
    let ends = Ends { local: at(1), peer: at(6) };
    let refused = dialler(&world, &carriers).connect(Box::new(near), ends).await;
    assert_eq!(refused.err(), Some(Insecure::Unnamed));
    let mut far = far;
    let mut sent = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut far, &mut sent).await.expect("closed");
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
            let refused = dialled(&tls, 5, server(&issued, &issued, versions)).await.0.err();
            assert_eq!(refused, Some(reason));
        }
    }
    let (stolen, thief) = (carriers.issue(&right), carriers.issue(&right));
    for versions in [V13, V12] {
        let refused = dialled(&tls, 5, server(&stolen, &thief, versions)).await.0.err();
        assert_eq!(refused, Some(Insecure::KeyNotProven));
    }
}

#[tokio::test]
async fn a_revoked_server_is_refused() {
    let (world, carriers) = (World::new(), TestAuthority::new("carriers"));
    let issued = carriers.issue(&Holder::of(&[TRUNK]));
    let mut to = trunk(&carriers);
    let list = carriers.revoked(&[issued.serial()], NOW + DAY);
    to.authorities =
        vec![trusted("carriers", &carriers).with_revocation_lists(vec![list]).expect("reads")];
    let mut settings = world.settings();
    settings.destinations = vec![to];
    let tls = Tls::new(&settings, clock()).expect("serves");
    let refused = dialled(&tls, 5, server(&issued, &issued, V13)).await.0.err();
    assert_eq!(refused, Some(Insecure::Revoked));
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
        address: at(6),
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
