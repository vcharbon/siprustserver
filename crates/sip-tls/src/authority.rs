//! [`Authority`]: a certification authority this side trusts, under a label of
//! its own.
//!
//! A chain is judged against one authority at a time, so what vouched for a
//! peer is known: an authority trusted for one customer never names another.

use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer, X509Certificate, X509Extension, X509Version};
use x509_parser::public_key::PublicKey;

use crate::crypto::provider;
use crate::settings::SettingsRefused;

/// The sizes of an RSA key the signatures of which are read here, in bits.
const RSA_BITS: std::ops::RangeInclusive<usize> = 2_048..=8_192;

/// An authority trusted to vouch for peers.
#[derive(Clone)]
pub struct Authority {
    label: Arc<str>,
    certificates: Vec<CertificateDer<'static>>,
    anchors: Vec<TrustAnchor<'static>>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("label", &self.label)
            .field("anchors", &self.anchors.len())
            .finish()
    }
}

impl Authority {
    /// The authority `label`, its certificates one or more. Refused when one
    /// does not read, is not an authority's, or could never vouch. The dates of
    /// these certificates are not looked at: they are trusted because they are
    /// stated here (RFC 5280 §6.1.1).
    pub fn new(
        label: &str,
        certificates: Vec<CertificateDer<'static>>,
    ) -> Result<Self, SettingsRefused> {
        if label.is_empty() || certificates.is_empty() {
            return Err(SettingsRefused::EmptyAuthority { label: label.to_string() });
        }
        let bad = |why: String| SettingsRefused::BadAuthority { label: label.to_string(), why };
        let anchors = certificates.iter().map(anchor).collect::<Result<_, _>>().map_err(bad)?;
        Ok(Self { label: label.into(), certificates, anchors })
    }

    /// [`new`](Self::new) of the certificates `pem` holds.
    pub fn from_pem(label: &str, pem: &[u8]) -> Result<Self, SettingsRefused> {
        let certificates = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>();
        let certificates = certificates.map_err(|_| SettingsRefused::BadAuthority {
            label: label.to_string(),
            why: "its certificates are not PEM".to_string(),
        })?;
        Self::new(label, certificates)
    }

    pub(crate) fn certificates(&self) -> &[CertificateDer<'static>] {
        &self.certificates
    }

    pub fn label(&self) -> &Arc<str> {
        &self.label
    }

    /// Whether one name and key is of both, under whatever certificates.
    pub(crate) fn shares_with(&self, other: &Self) -> bool {
        self.anchors.iter().any(|one| other.anchors.iter().any(|two| is_one_key(one, two)))
    }

    pub(crate) fn anchors(&self) -> &[TrustAnchor<'static>] {
        &self.anchors
    }

    /// Whether one of `issuers`, the names a chain's certificates state of who
    /// issued them, is a certificate of this authority.
    pub(crate) fn is_among(&self, issuers: &[Vec<u8>]) -> bool {
        self.anchors.iter().any(|anchor| issuers.iter().any(|name| **name == *anchor.subject))
    }
}

/// Whether `one` and `other` are of one name and key, under whatever certificates.
pub(crate) fn is_one_key(one: &TrustAnchor<'_>, other: &TrustAnchor<'_>) -> bool {
    one.subject == other.subject && one.subject_public_key_info == other.subject_public_key_info
}

/// Whether some signature by the key of `anchor` is accepted here, `stated` being
/// that key read.
fn is_key_accepted(anchor: &TrustAnchor<'_>, stated: &PublicKey<'_>) -> bool {
    let accepted = provider().signature_verification_algorithms.all;
    let is_sized = match stated {
        PublicKey::RSA(key) => RSA_BITS.contains(&key.key_size()),
        _ => true,
    };
    is_sized && accepted.iter().any(|one| is_key_for(anchor, *one))
}

/// Whether the key of `anchor` is of the type `algorithm` verifies by.
pub(crate) fn is_key_for(
    anchor: &TrustAnchor<'_>,
    algorithm: &dyn SignatureVerificationAlgorithm,
) -> bool {
    states(&anchor.subject_public_key_info, &algorithm.public_key_alg_id())
}

/// Whether `der` begins with the algorithm identifier `id`, its parameters
/// included, as the TLS library compares it.
pub(crate) fn states(der: &[u8], id: &[u8]) -> bool {
    let is_as_long = der.get(1).is_some_and(|length| usize::from(*length) == id.len());
    is_as_long && der.get(2..).is_some_and(|der| der.starts_with(id))
}

/// What a chain may end at, `der` being an authority's: one of version 3 says so
/// (RFC 5280 §4.2.1.9), the holder of any other could issue its neighbour's.
fn anchor(der: &CertificateDer<'static>) -> Result<TrustAnchor<'static>, String> {
    let (rest, read) = X509Certificate::from_der(der).map_err(|e| e.to_string())?;
    if !rest.is_empty() {
        return Err("more than a certificate is stated".to_string());
    }
    let unreadable =
        |e: &X509Extension<'_>| matches!(e.parsed_extension(), ParsedExtension::ParseError { .. });
    if read.extensions_map().is_err() || read.extensions().iter().any(unreadable) {
        return Err("one of its extensions does not read".to_string());
    }
    let stated = read.basic_constraints().map_err(|e| e.to_string())?;
    let usage = read.key_usage().map_err(|e| e.to_string())?;
    let is_authority = match stated {
        Some(constraints) => constraints.value.ca,
        None => read.version() == X509Version::V1,
    };
    if !is_authority || usage.is_some_and(|usage| !usage.value.key_cert_sign()) {
        return Err("the certificate is not an authority's".to_string());
    }
    let anchor = webpki::anchor_from_trusted_cert(der).map_err(|e| e.to_string())?.to_owned();
    let key = read.public_key().parsed().map_err(|e| e.to_string())?;
    if !is_key_accepted(&anchor, &key) {
        return Err("no signature by a key of its type or size is accepted here".to_string());
    }
    Ok(anchor)
}
