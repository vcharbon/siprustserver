//! [`Authority`]: a certification authority this side trusts, under a label of
//! its own, with its revocation lists.
//!
//! A chain is judged against one authority at a time, so what vouched for a
//! peer is known: an authority trusted for one customer never names another.

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, TrustAnchor};
use webpki::{CertRevocationList, OwnedCertRevocationList};

use crate::lists;
use crate::settings::SettingsRefused;

/// An authority trusted to vouch for peers.
#[derive(Clone)]
pub struct Authority {
    label: Arc<str>,
    certificates: Vec<CertificateDer<'static>>,
    anchors: Vec<TrustAnchor<'static>>,
    lists_der: Vec<CertificateRevocationListDer<'static>>,
    lists: Vec<Arc<CertRevocationList<'static>>>,
    /// When each list is due to be renewed, in seconds since 1970.
    due: Vec<i64>,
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

impl Authority {
    /// The authority `label`, its certificates one or more. Refused when one
    /// does not read. The dates of these certificates are not looked at: they
    /// are trusted because they are stated here (RFC 5280 §6.1.1).
    pub fn new(
        label: &str,
        certificates: Vec<CertificateDer<'static>>,
    ) -> Result<Self, SettingsRefused> {
        if label.is_empty() || certificates.is_empty() {
            return Err(SettingsRefused::EmptyAuthority { label: label.to_string() });
        }
        let anchor = |der: &CertificateDer<'static>| {
            webpki::anchor_from_trusted_cert(der).map(|anchor| anchor.to_owned())
        };
        let anchors =
            certificates.iter().map(anchor).collect::<Result<Vec<_>, _>>().map_err(|e| {
                SettingsRefused::BadAuthority { label: label.to_string(), why: e.to_string() }
            })?;
        Ok(Self {
            label: label.into(),
            certificates,
            anchors,
            lists_der: Vec::new(),
            lists: Vec::new(),
            due: Vec::new(),
        })
    }

    /// This authority, each certificate of a chain it vouches for being covered
    /// by one of `lists`, issued by who issued it, or refused. Refused when there
    /// is none, one does not read or is not signed by the authority it names, or
    /// two are of one issuer for one scope: only one would count.
    pub fn with_revocation_lists(
        mut self,
        lists: Vec<CertificateRevocationListDer<'static>>,
    ) -> Result<Self, SettingsRefused> {
        let refused =
            |why: String| SettingsRefused::BadRevocationList { label: self.label.to_string(), why };
        if lists.is_empty() {
            return Err(refused("no list is stated".to_string()));
        }
        self.due = lists::check(&self.certificates, &lists).map_err(refused)?;
        let read = |der: &CertificateRevocationListDer<'static>| {
            OwnedCertRevocationList::from_der(der).map(|list| Arc::new(list.into()))
        };
        self.lists = lists
            .iter()
            .map(read)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| refused(e.to_string()))?;
        self.lists_der = lists;
        Ok(self)
    }

    pub fn label(&self) -> &Arc<str> {
        &self.label
    }

    pub(crate) fn certificates(&self) -> &[CertificateDer<'static>] {
        &self.certificates
    }

    pub(crate) fn revocation_lists(&self) -> &[CertificateRevocationListDer<'static>] {
        &self.lists_der
    }

    pub(crate) fn anchors(&self) -> &[TrustAnchor<'static>] {
        &self.anchors
    }

    pub(crate) fn lists(&self) -> Vec<&CertRevocationList<'static>> {
        self.lists.iter().map(AsRef::as_ref).collect()
    }

    /// Whether one of its lists should have been renewed before `now`, in
    /// seconds since 1970.
    pub(crate) fn is_late(&self, now: i64) -> bool {
        self.due.iter().any(|due| *due < now)
    }

    /// Whether one of `issuers`, the names a chain's certificates state of who
    /// issued them, is a certificate of this authority.
    pub(crate) fn is_among(&self, issuers: &[Vec<u8>]) -> bool {
        self.anchors.iter().any(|anchor| issuers.iter().any(|name| **name == *anchor.subject))
    }
}
