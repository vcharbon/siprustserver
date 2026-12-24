//! The connections this side opens: the server must prove the name configured
//! for its address, by an authority trusted for it.

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, Resumption, WebPkiServerVerifier};
use rustls::crypto::{
    verify_tls12_signature, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use sip_net::stream::{Insecure, PeerCertificate, PeerName};
use webpki::EndEntityCert;

use crate::authority::{among, check_length, Authority};
use crate::certificate;
use crate::crypto::{CertificateTime, VERSIONS};
use crate::reason;
use crate::settings::{Ready, SettingsRefused};

/// Requires a chain and a name one of the authorities vouches for, each judged
/// by the TLS library's own verifier of servers.
pub(crate) struct ServerChain {
    verifiers: Vec<(Arc<str>, Arc<WebPkiServerVerifier>)>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for ServerChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let labels = self.verifiers.iter().map(|(label, _)| label);
        f.debug_list().entries(labels).finish()
    }
}

impl ServerChain {
    pub fn new(
        authorities: &[Authority],
        provider: &Arc<CryptoProvider>,
        algorithms: WebPkiSupportedAlgorithms,
        stale_lists: bool,
    ) -> Result<Self, SettingsRefused> {
        if authorities.is_empty() {
            return Err(SettingsRefused::NoAuthority);
        }
        let verifier = |authority: &Authority| {
            let bad = |why: String| SettingsRefused::BadAuthority {
                label: authority.label().to_string(),
                why,
            };
            let mut roots = RootCertStore::empty();
            for certificate in authority.certificates() {
                roots.add(certificate.clone()).map_err(|e| bad(e.to_string()))?;
            }
            let lists = authority.revocation_lists().to_vec();
            let mut building =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .with_crls(lists);
            if !stale_lists {
                building = building.enforce_revocation_expiration();
            }
            let verifier = building.build().map_err(|e| bad(e.to_string()))?;
            Ok((authority.label().clone(), verifier))
        };
        let verifiers = authorities.iter().map(verifier).collect::<Result<Vec<_>, _>>()?;
        Ok(Self { verifiers, algorithms })
    }

    /// The authorities that vouch for `first` as the server `name`, one at
    /// least.
    fn vouching(
        &self,
        first: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        now: UnixTime,
    ) -> Result<Vec<Arc<str>>, Insecure> {
        check_length(others)?;
        among(self.verifiers.iter().map(|(label, verifier)| {
            match verifier.verify_server_cert(first, others, name, &[], now) {
                Ok(_) => Ok(label.clone()),
                Err(Error::InvalidCertificate(why)) => Err(reason::of_certificate(&why)),
                Err(_) => Err(Insecure::Untrusted),
            }
        }))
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
        self.vouching(end_entity, intermediates, server_name, now).map_err(reason::to_tls)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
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
    ) -> Result<(PeerName, Option<PeerCertificate>), Insecure> {
        let (first, others) = chain.split_first().ok_or(Insecure::NoCertificate)?;
        let vouching = self.chain.vouching(first, others, &self.name, now)?;
        let parsed = EndEntityCert::try_from(first).map_err(|e| reason::of_chain(&e))?;
        let facts = certificate::facts(first, &parsed, vouching)?;
        Ok((self.peer.clone(), Some(facts)))
    }
}
