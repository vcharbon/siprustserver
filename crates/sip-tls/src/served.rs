//! The connections peers open: which configuration serves one, and who its peer
//! is once the handshake is over.

use std::net::{IpAddr, SocketAddr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::{NoServerSessionStorage, ServerConfig};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::Error;
use sip_net::stream::{Insecure, PeerCertificate, PeerName};
use tokio::sync::watch;

use crate::authority::Authority;
use crate::certificate;
use crate::crypto::{CertificateTime, VERSIONS};
use crate::judging::{Asked, Judging, Shown};
use crate::known_addresses::KnownAddresses;
use crate::settings::Serving;
use crate::turns::Turns;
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
    /// Where the changes of what the check of revocations answers are told, if one
    /// is set; [`Insecure::Fault`] where it fails.
    pub fn revocations(&self) -> Result<Option<watch::Receiver<u64>>, Insecure> {
        let Some(check) = &self.judging.revocation else { return Ok(None) };
        let told = catch_unwind(AssertUnwindSafe(|| check.changes()));
        told.map(Some).map_err(|_| Insecure::Fault)
    }

    /// Goes on with the turns of `before`, where the check is the same: those it
    /// still holds count. Another waits for none of them.
    pub fn keep_turns(&mut self, before: &Self) {
        let is_same = match (&self.judging.revocation, &before.judging.revocation) {
            (Some(check), Some(before)) => Arc::ptr_eq(check, before),
            _ => false,
        };
        if is_same {
            Turns::keep(&mut self.turns, &before.turns);
        }
    }

    /// Whether a peer is known to come from `address`, or to be there.
    pub fn knows(&self, address: IpAddr) -> bool {
        let remembered = |known: &Arc<dyn KnownAddresses>| {
            catch_unwind(AssertUnwindSafe(|| known.knows(address))).unwrap_or_default()
        };
        self.without_certificate.contains_key(&address.to_canonical())
            || self.destinations.are_at(address)
            || self.known_addresses.as_ref().is_some_and(remembered)
    }

    /// `peer` proved who it is from `address`.
    pub fn proved(&self, address: IpAddr, peer: &PeerName) {
        let Some(known) = &self.known_addresses else { return };
        if catch_unwind(AssertUnwindSafe(|| known.proved(address, peer))).is_err() {
            tracing::warn!(%peer, "what remembers where peers connect from failed");
        }
    }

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
        asked: Asked,
    ) -> Result<(PeerName, Option<PeerCertificate>), Insecure> {
        let Some((first, others)) = chain.split_first() else {
            let listed = self.without_certificate.get(&from.ip().to_canonical());
            return listed.map(|name| (name.clone(), None)).ok_or(Insecure::NoCertificate);
        };
        let shown = Shown::read(first, others)?;
        let vouching = self.judging.vouching(&self.authorities, &shown, now, asked)?;
        let facts = certificate::facts(first, &shown, vouching, self.sip_uri_names)?;
        let named = catch_unwind(AssertUnwindSafe(|| self.policy.name(&facts, from)));
        match named {
            Ok(Some(name)) => Ok((name, Some(facts))),
            Ok(None) => Err(Insecure::Unnamed),
            Err(_) => Err(Insecure::Fault),
        }
    }
}
