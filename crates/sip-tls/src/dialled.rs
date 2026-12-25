//! The connections this side opens: the server must prove the name configured
//! for its address, by an authority trusted for it.

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, Resumption};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};
use sip_net::stream::{Insecure, PeerCertificate, PeerName};

use crate::authority::Authority;
use crate::certificate;
use crate::crypto::{CertificateTime, VERSIONS};
use crate::destination::Ready;
use crate::judging::{Asked, Judging, Shown};
use crate::reason;

/// Requires a chain one of the authorities vouches for, and the name. Revocation is
/// asked about once the server proved the key.
#[derive(Clone)]
pub(crate) struct ServerChain {
    pub authorities: Arc<[Authority]>,
    pub judging: Judging,
}

impl fmt::Debug for ServerChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerChain")
            .field("authorities", &self.authorities)
            .finish_non_exhaustive()
    }
}

impl ServerChain {
    /// The authorities that vouch for what is `shown` as the server `name`, one
    /// at least.
    fn vouching(
        &self,
        shown: &Shown<'_>,
        name: &ServerName<'_>,
        now: UnixTime,
        asked: Asked,
    ) -> Result<Vec<Arc<str>>, Insecure> {
        let vouching = self.judging.vouching(&self.authorities, shown, now, asked)?;
        shown.own.verify_is_valid_for_subject_name(name).map_err(|_| Insecure::Unnamed)?;
        Ok(vouching)
    }
}

impl ServerCertVerifier for ServerChain {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let shown = Shown::read(end_entity, intermediates).map_err(reason::to_tls)?;
        self.vouching(&shown, server_name, now, Asked::Nothing).map_err(reason::to_tls)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.judging.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.judging.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.judging.algorithms.supported_schemes()
    }
}

/// The configuration that asks `chain` of the server and shows it `own`. No
/// session is kept.
pub(crate) fn client_config(
    (provider, clock): (&Arc<CryptoProvider>, &CertificateTime),
    chain: Arc<ServerChain>,
    own: Arc<CertifiedKey>,
    extended_master_secret: bool,
) -> Result<ClientConfig, Error> {
    let mut config = ClientConfig::builder_with_details(provider.clone(), Arc::new(clock.clone()))
        .with_protocol_versions(VERSIONS)?
        .dangerous()
        .with_custom_certificate_verifier(chain)
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(own)));
    config.resumption = Resumption::disabled();
    config.enable_sni = true;
    config.enable_early_data = false;
    config.enable_secret_extraction = false;
    config.require_ems = extended_master_secret;
    config.cert_compressors = Vec::new();
    config.cert_decompressors = Vec::new();
    Ok(config)
}

impl Ready {
    /// The peer that showed `chain` here, judged at `now`.
    pub fn server(
        &self,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
        asked: Asked,
    ) -> Result<(PeerName, Option<PeerCertificate>), Insecure> {
        let (first, others) = chain.split_first().ok_or(Insecure::NoCertificate)?;
        let shown = Shown::read(first, others)?;
        let vouching = self.chain.vouching(&shown, &self.name, now, asked)?;
        let facts = certificate::facts(first, &shown, vouching, false)?;
        Ok((self.peer.clone(), Some(facts)))
    }
}
