//! [`Authority`]: a certification authority this side trusts, under a label of
//! its own, with its revocation lists.
//!
//! A chain is judged against one authority at a time, so what vouched for a
//! peer is known: an authority trusted for one customer never names another.

use std::sync::Arc;

use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, SignatureVerificationAlgorithm, TrustAnchor,
    UnixTime,
};

use crate::crypto::provider;
use crate::issuer::Issuer;
use crate::lists::{with_issuers, List};
use crate::settings::SettingsRefused;

/// An authority trusted to vouch for peers.
#[derive(Clone)]
pub struct Authority {
    label: Arc<str>,
    certificates: Vec<Issuer>,
    /// What a chain may end at: one for each certificate no list revokes.
    anchors: Vec<TrustAnchor<'static>>,
    /// The certificates that sign its lists, its own first.
    issuers: Vec<Issuer>,
    lists: Vec<Arc<List>>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("label", &self.label)
            .field("anchors", &self.anchors.len())
            .field("lists", &self.lists.len())
            .finish()
    }
}

fn algorithms() -> &'static [&'static dyn SignatureVerificationAlgorithm] {
    provider().signature_verification_algorithms.all
}

impl Authority {
    /// The authority `label`, its certificates one or more. Refused when one
    /// does not read or is not an authority's. The dates of these certificates
    /// are not looked at: they are trusted because they are stated here (RFC 5280
    /// §6.1.1).
    pub fn new(
        label: &str,
        certificates: Vec<CertificateDer<'static>>,
    ) -> Result<Self, SettingsRefused> {
        if label.is_empty() || certificates.is_empty() {
            return Err(SettingsRefused::EmptyAuthority { label: label.to_string() });
        }
        let bad = |why: String| SettingsRefused::BadAuthority { label: label.to_string(), why };
        let read = certificates.iter().map(Issuer::read).collect::<Result<Vec<_>, _>>();
        let authority = Self {
            label: label.into(),
            certificates: read.map_err(bad)?,
            anchors: Vec::new(),
            issuers: Vec::new(),
            lists: Vec::new(),
        };
        let anchors = authority.certificates.iter().map(anchor).collect::<Result<_, _>>();
        Ok(Self { anchors: anchors.map_err(bad)?, ..authority })
    }

    /// This authority, each certificate of a chain it vouches for being covered
    /// by one of `lists` or refused. `issuers` are the certificates of the
    /// authorities under it that issue some of them. Refused when there is no
    /// list, or one could never count: it does not read, its issuer is not
    /// stated, or did not sign it by an algorithm accepted of a peer.
    pub fn with_revocation_lists(
        self,
        issuers: Vec<CertificateDer<'static>>,
        lists: Vec<CertificateRevocationListDer<'static>>,
    ) -> Result<Self, SettingsRefused> {
        let bad =
            |why: String| SettingsRefused::BadRevocationList { label: self.label.to_string(), why };
        if lists.is_empty() {
            return Err(bad("no list is stated".to_string()));
        }
        let issuers = with_issuers(self.certificates.clone(), &issuers, algorithms());
        let issuers = issuers.map_err(bad)?;
        let read = |der| List::read(der, &issuers, algorithms()).map(Arc::new);
        let lists = lists.iter().map(read).collect::<Result<_, _>>().map_err(bad)?;
        Ok(Self { issuers, lists, ..self })
    }

    pub fn label(&self) -> &Arc<str> {
        &self.label
    }

    /// Whether one certificate is of both.
    pub(crate) fn shares_with(&self, other: &Self) -> bool {
        let is_others = |one: &Issuer| other.certificates.iter().any(|c| c.der == one.der);
        self.certificates.iter().any(is_others)
    }

    pub(crate) fn anchors(&self) -> &[TrustAnchor<'static>] {
        &self.anchors
    }

    pub(crate) fn lists(&self) -> &[Arc<List>] {
        &self.lists
    }

    /// Whether one of its lists should have been renewed before `now`.
    pub(crate) fn is_late(&self, now: UnixTime) -> bool {
        self.lists.iter().any(|list| list.is_late(now))
    }

    /// Whether one of `issuers`, the names a chain's certificates state of who
    /// issued them, is a certificate of this authority.
    pub(crate) fn is_among(&self, issuers: &[Vec<u8>]) -> bool {
        self.anchors.iter().any(|anchor| issuers.iter().any(|name| **name == *anchor.subject))
    }

    /// This authority, less those of its certificates a list of `all` revokes:
    /// a peer shows none of them, so its chain would not tell.
    pub(crate) fn standing(&self, all: &[Authority]) -> Result<Self, SettingsRefused> {
        let revoked = |own: &Issuer| {
            let by = |of: &Authority| {
                of.lists.iter().any(|list| list.revokes(own, &of.issuers, algorithms()))
            };
            all.iter().any(by)
        };
        let (gone, left): (Vec<_>, Vec<_>) = self.certificates.iter().partition(|c| revoked(c));
        if !gone.is_empty() {
            tracing::warn!(
                authority = %self.label,
                revoked = gone.len(),
                left = left.len(),
                "a certificate of an authority is revoked: it vouches for nobody"
            );
        }
        let bad = |why| SettingsRefused::BadAuthority { label: self.label.to_string(), why };
        let anchors = left.into_iter().map(anchor).collect::<Result<_, _>>().map_err(bad)?;
        Ok(Self { anchors, ..self.clone() })
    }
}

fn anchor(certificate: &Issuer) -> Result<TrustAnchor<'static>, String> {
    let anchor = webpki::anchor_from_trusted_cert(&certificate.der);
    anchor.map(|anchor| anchor.to_owned()).map_err(|e| e.to_string())
}
