//! The connections peers open: which configuration serves one, and who its peer
//! is once the handshake is over.

use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::{NoServerSessionStorage, ServerConfig};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::Error;
use sip_net::stream::{Insecure, PeerCertificate, PeerName};
use webpki::EndEntityCert;

use crate::authority::{Authority, Judging};
use crate::certificate;
use crate::crypto::{CertificateTime, VERSIONS};
use crate::reason;
use crate::settings::Serving;
use crate::verifier::ClientChain;

/// The configuration that shows `own` and asks a certificate of the peer,
/// `mandatory` or not. No session is kept and no ticket issued, so each
/// connection shows its certificate (RFC 9325 §3.4 lets a resumed one skip it).
pub(crate) fn server_config(
    (provider, clock): (&Arc<CryptoProvider>, &CertificateTime),
    (authorities, judging, mandatory): (Arc<[Authority]>, Judging, bool),
    own: Arc<CertifiedKey>,
    extended_master_secret: bool,
) -> Result<ServerConfig, Error> {
    let verifier = Arc::new(ClientChain { authorities, judging, mandatory });
    let mut config = ServerConfig::builder_with_details(provider.clone(), Arc::new(clock.clone()))
        .with_protocol_versions(VERSIONS)?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(own)));
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.send_half_rtt_data = false;
    config.enable_secret_extraction = false;
    config.require_ems = extended_master_secret;
    config.cert_compressors = Vec::new();
    config.cert_decompressors = Vec::new();
    Ok(config)
}

impl Serving {
    /// Whether a peer may ask for `name`.
    pub fn answers_to(&self, name: Option<&str>) -> bool {
        match name {
            Some(name) => self.server_names.contains(&name.to_ascii_lowercase()),
            None => !self.server_name_required,
        }
    }

    /// The configuration for a peer that comes `from` there.
    pub fn config_for(&self, from: SocketAddr) -> Arc<ServerConfig> {
        let listed = self.without_certificate.contains_key(&from.ip().to_canonical());
        if listed { &self.one_way } else { &self.mutual }.clone()
    }

    /// The peer that comes `from` there and showed `chain`, judged at `now`. One
    /// that showed no certificate is the peer listed at its address.
    pub fn client(
        &self,
        chain: &[CertificateDer<'_>],
        from: SocketAddr,
        now: UnixTime,
    ) -> Result<(PeerName, Option<PeerCertificate>), Insecure> {
        let Some((first, others)) = chain.split_first() else {
            let listed = self.without_certificate.get(&from.ip().to_canonical());
            return listed.map(|name| (name.clone(), None)).ok_or(Insecure::NoCertificate);
        };
        let parsed = EndEntityCert::try_from(first).map_err(|e| reason::of_chain(&e))?;
        let vouching = self.judging.vouching(&self.authorities, &parsed, others, now)?;
        let facts = certificate::facts(first, &parsed, vouching)?;
        let named = catch_unwind(AssertUnwindSafe(|| self.policy.name(&facts, from)));
        match named {
            Ok(Some(name)) => Ok((name, Some(facts))),
            Ok(None) => Err(Insecure::Unnamed),
            Err(_) => Err(Insecure::Fault),
        }
    }
}
