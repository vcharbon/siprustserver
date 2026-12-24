//! [`OwnCertificate`]: what this side proves itself with.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use webpki::EndEntityCert;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::settings::SettingsRefused;

/// A certificate, the ones that lead to its authority, and its private key,
/// which no text here ever holds.
#[derive(Clone)]
pub struct OwnCertificate {
    chain: Vec<CertificateDer<'static>>,
    key: Arc<PrivateKeyDer<'static>>,
}

impl fmt::Debug for OwnCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnCertificate").field("chain", &self.chain.len()).finish_non_exhaustive()
    }
}

fn refused(why: impl fmt::Display) -> SettingsRefused {
    SettingsRefused::OwnCertificate { why: why.to_string() }
}

impl OwnCertificate {
    /// `chain` starts with this side's certificate.
    pub fn new(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Self {
        Self { chain, key: Arc::new(key) }
    }

    /// Reads the certificates of `chain` and the one private key of `key`, both
    /// in PEM. A refusal says nothing of what `key` holds.
    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Self, SettingsRefused> {
        let chain = CertificateDer::pem_slice_iter(chain)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| refused("the chain is not PEM"))?;
        let mut keys = PrivateKeyDer::pem_slice_iter(key);
        let Some(Ok(key)) = keys.next() else {
            return Err(refused("no private key in PEM is stated"));
        };
        if keys.next().is_some() {
            return Err(refused("more than one private key is stated"));
        }
        Ok(Self::new(chain, key))
    }

    /// The seconds since 1970 between which the certificate holds.
    fn dates(&self) -> Result<(i64, i64), SettingsRefused> {
        let der = self.chain.first().ok_or_else(|| refused("no certificate is stated"))?;
        let (_, read) = X509Certificate::from_der(der).map_err(refused)?;
        let validity = read.validity();
        Ok((validity.not_before.timestamp(), validity.not_after.timestamp()))
    }

    /// How long after 1970 the chain shown stops holding: the first of its
    /// certificates to end.
    pub fn ends_at(&self) -> Result<Duration, SettingsRefused> {
        let (_, own) = self.dates()?;
        let not_after = self.chain.iter().skip(1).try_fold(own, |first, der| {
            let (_, read) = X509Certificate::from_der(der).map_err(refused)?;
            Ok(first.min(read.validity().not_after.timestamp()))
        })?;
        u64::try_from(not_after).map(Duration::from_secs).map_err(refused)
    }

    /// What signs for this side, once the certificate holds at `now`, is that of
    /// the key, and is for each of `names`.
    pub(crate) fn certified(
        &self,
        provider: &CryptoProvider,
        now: UnixTime,
        names: &[ServerName<'_>],
    ) -> Result<Arc<CertifiedKey>, SettingsRefused> {
        let (not_before, not_after) = self.dates()?;
        let now = i64::try_from(now.as_secs()).map_err(refused)?;
        if now < not_before || now > not_after {
            return Err(refused("the certificate is outside its dates"));
        }
        let key = provider
            .key_provider
            .load_private_key(self.key.clone_key())
            .map_err(|_| refused("the private key is of no kind known here"))?;
        let certified = CertifiedKey::new(self.chain.clone(), key);
        certified.keys_match().map_err(|_| refused("the private key is not the certificate's"))?;
        let own = certified.end_entity_cert().map_err(refused)?;
        let own = EndEntityCert::try_from(own).map_err(refused)?;
        for name in names {
            own.verify_is_valid_for_subject_name(name)
                .map_err(|_| refused(format!("the certificate is not for {}", name.to_str())))?;
        }
        Ok(Arc::new(certified))
    }
}
