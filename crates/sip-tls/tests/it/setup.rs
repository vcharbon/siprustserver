//! What the tests share: a listener over a pipe, and peers made with the TLS
//! library alone, which a test may have misbehave.

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::ResolvesClientCert;
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme, SupportedProtocolVersion,
};
use sip_clock::Clock;
use sip_net::stream::{ByteStream, Ends, Insecure, PeerName, Secured, Securing};
use sip_tls::{
    Authority, ListSource, ListedAuthority, NamedPeers, OwnCertificate, PeerEntry, Renewal,
    RevocationCheck, RevocationLists, Tls, TlsSettings,
};
use sip_tls_testkit::{Holder, Issued, TestAuthority, NOW};
use tokio::io::{duplex, DuplexStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

pub const HERE: &str = "sip.here.example";
pub static V13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
pub static V12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

pub fn at(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 5061))
}

pub fn name(text: &str) -> PeerName {
    PeerName::new(text).expect("a peer name")
}

pub fn clock() -> Clock {
    Clock::test_at(NOW * 1_000)
}

pub fn own(issued: &Issued) -> OwnCertificate {
    OwnCertificate::new(issued.chain.clone(), issued.key.clone_key())
}

pub fn trusted(label: &str, authority: &TestAuthority) -> Authority {
    Authority::new(label, vec![authority.certificate()]).expect("reads")
}

pub type Lists = Vec<CertificateRevocationListDer<'static>>;

/// The lists of `authorities`, the first trusted as `label` and the others under
/// it, as `source` gives them.
pub fn listed(
    label: &str,
    authorities: &[&TestAuthority],
    source: Arc<dyn ListSource>,
) -> ListedAuthority {
    let (root, under) = authorities.split_first().expect("an authority");
    let under = under.iter().map(|one| one.certificate()).collect();
    ListedAuthority::new(&trusted(label, root), under, source).expect("reads")
}

/// The same for several, their sources asked once.
pub async fn kept(lists: Vec<(&str, &[&TestAuthority], Lists)>) -> Arc<dyn RevocationCheck> {
    let of = |(label, authorities, lists): (&str, &[&TestAuthority], Lists)| {
        listed(label, authorities, Arc::new(lists))
    };
    let lists =
        RevocationLists::keep(lists.into_iter().map(of).collect(), Renewal::default(), clock());
    lists.asked().await;
    lists
}

pub fn peers(entries: &[(&str, &str)]) -> Arc<NamedPeers> {
    let entry = |(pattern, authority): &(&str, &str)| PeerEntry {
        pattern: pattern.to_string(),
        authority: Some(authority.to_string()),
        peer: None,
    };
    Arc::new(NamedPeers::new(entries.iter().map(entry).collect()))
}

/// This side's authority, and one of customers whose boxes connect here.
pub struct World {
    pub ours: TestAuthority,
    pub customers: TestAuthority,
}

impl World {
    pub fn new() -> Self {
        Self { ours: TestAuthority::new("ours"), customers: TestAuthority::new("customers") }
    }

    /// A listener named [`HERE`] for `*.boxes.example`.
    pub fn settings(&self) -> TlsSettings {
        TlsSettings::new(
            own(&self.ours.issue(&Holder::of(&[HERE]))),
            vec![HERE.to_string()],
            vec![trusted("customers", &self.customers)],
            peers(&[("*.boxes.example", "customers")]),
        )
    }

    pub fn tls(&self) -> Tls {
        Tls::new(&self.settings(), clock()).expect("serves")
    }

    pub fn a_box(&self) -> Issued {
        self.customers.issue(&Holder::of(&["a.boxes.example"]))
    }
}

/// Takes any server: what a test asks is what the listener does.
#[derive(Debug)]
struct AnyServer;

impl ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// `chain` shown with `key`, which may not be its own.
pub fn shown(chain: &Issued, key: &Issued) -> Arc<dyn ResolvesClientCert> {
    let provider = default_provider();
    let key = provider.key_provider.load_private_key(key.key.clone_key()).expect("a key");
    Arc::new(SingleCertAndKey::from(CertifiedKey::new(chain.chain.clone(), key)))
}

pub fn client_with(
    resolver: Option<Arc<dyn ResolvesClientCert>>,
    versions: &[&'static SupportedProtocolVersion],
) -> ClientConfig {
    let building = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(versions)
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer));
    match resolver {
        Some(resolver) => building.with_client_cert_resolver(resolver),
        None => building.with_no_client_auth(),
    }
}

/// A peer that shows `issued`.
pub fn client(issued: &Issued) -> ClientConfig {
    client_with(Some(shown(issued, issued)), rustls::ALL_VERSIONS)
}

pub type Client = std::io::Result<TlsStream<DuplexStream>>;

/// What `tls` makes of a connection from `from` that asks for `server` with
/// `config`, and what that peer sees of it.
pub async fn met(
    tls: &Tls,
    from: SocketAddr,
    server: &str,
    config: ClientConfig,
) -> (Result<Secured, Insecure>, Client) {
    met_with(tls, from, server, Arc::new(config)).await
}

pub async fn met_with(
    tls: &Tls,
    from: SocketAddr,
    server: &str,
    config: Arc<ClientConfig>,
) -> (Result<Secured, Insecure>, Client) {
    let (near, far) = duplex(64 * 1024);
    let near: ByteStream = Box::new(near);
    let server = ServerName::try_from(server.to_string()).expect("a server name");
    let ends = Ends { local: at(1), peer: from };
    let connecting = TlsConnector::from(config);
    tokio::join!(tls.accept(near, ends), connecting.connect(server, far))
}

/// Why `tls` refuses a peer that shows `issued`, or the name it gives it.
pub async fn verdict(tls: &Tls, issued: &Issued) -> Result<String, Insecure> {
    let (secured, _client) = met(tls, at(7), HERE, client(issued)).await;
    secured.map(|secured| secured.peer.name.to_string())
}
