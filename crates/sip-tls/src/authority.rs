//! [`Authority`]: a certification authority this side trusts, under a label of
//! its own, with its revocation lists.
//!
//! A chain is judged against one authority at a time, so what vouched for a
//! peer is known: an authority trusted for one customer never names another.

use std::sync::Arc;

use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, TrustAnchor, UnixTime};
use sip_net::stream::Insecure;
use webpki::{
    EndEntityCert, ExpirationPolicy, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage,
    OwnedCertRevocationList, RequiredEkuNotFoundContext, RevocationCheckDepth, RevocationOptions,
    RevocationOptionsBuilder, UnknownStatusPolicy,
};

use crate::reason;
use crate::settings::SettingsRefused;

/// What the key usage a peer's certificate states must allow, when it states
/// any (RFC 5280 §4.2.1.12).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KeyUse {
    /// Anything: RFC 5924 leaves it to local policy, and customers' certificates
    /// are issued for many uses.
    #[default]
    Any,
    /// Authentication, as a client or as a server: public authorities issue
    /// certificates for servers alone.
    Authentication,
}

impl ExtendedKeyUsageValidator for KeyUse {
    fn validate(&self, stated: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        let mut present = Vec::new();
        for purpose in stated {
            present.push(purpose?.to_decoded_oid());
        }
        let authenticates = |oid: &Vec<usize>| {
            oid == KeyUsage::CLIENT_AUTH_REPR || oid == KeyUsage::SERVER_AUTH_REPR
        };
        let allowed = *self == Self::Any || present.is_empty() || present.iter().any(authenticates);
        if allowed {
            return Ok(());
        }
        Err(webpki::Error::RequiredEkuNotFoundContext(RequiredEkuNotFoundContext {
            required: KeyUsage::client_auth(),
            present,
        }))
    }
}

/// An authority trusted to vouch for peers.
#[derive(Clone)]
pub struct Authority {
    label: Arc<str>,
    certificates: Vec<CertificateDer<'static>>,
    anchors: Vec<TrustAnchor<'static>>,
    lists_der: Vec<CertificateRevocationListDer<'static>>,
    lists: Vec<Arc<webpki::CertRevocationList<'static>>>,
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
        })
    }

    /// This authority, each certificate of a chain it vouches for being covered
    /// by one of `lists`, issued by who issued it, or refused. Refused when there
    /// is none or one does not read.
    pub fn with_revocation_lists(
        mut self,
        lists: Vec<CertificateRevocationListDer<'static>>,
    ) -> Result<Self, SettingsRefused> {
        let refused =
            |why: String| SettingsRefused::BadRevocationList { label: self.label.to_string(), why };
        if lists.is_empty() {
            return Err(refused("no list is stated".to_string()));
        }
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
}

/// The most certificates a peer may show with its own: every authority searches
/// them for a path, so their number is what a stranger can make that cost.
const OTHERS_MAX: usize = 8;

/// Refuses a chain longer than one is searched for.
pub(crate) fn check_length(others: &[CertificateDer<'_>]) -> Result<(), Insecure> {
    if others.len() > OTHERS_MAX {
        Err(Insecure::Untrusted)
    } else {
        Ok(())
    }
}

/// How a chain is judged, whatever the authority.
#[derive(Clone, Copy)]
pub(crate) struct Judging {
    pub algorithms: WebPkiSupportedAlgorithms,
    pub key_use: KeyUse,
    /// A revocation list past its next update still tells who is revoked.
    pub stale_lists: bool,
}

impl Judging {
    /// Whether `authority` vouches at `now` for `certificate`, `others` being
    /// what its holder showed with it.
    fn vouches(
        self,
        authority: &Authority,
        certificate: &EndEntityCert<'_>,
        others: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Insecure> {
        let lists: Vec<_> = authority.lists.iter().map(AsRef::as_ref).collect();
        certificate
            .verify_for_usage(
                self.algorithms.all,
                &authority.anchors,
                others,
                now,
                self.key_use,
                self.revocation(&lists),
                None,
            )
            .map(|_| ())
            .map_err(|e| reason::of_chain(&e))
    }

    /// Every certificate below the anchor is covered or refused; `None` for an
    /// authority with no list.
    fn revocation<'a>(
        self,
        lists: &'a [&'a webpki::CertRevocationList<'a>],
    ) -> Option<RevocationOptions<'a>> {
        let expiry =
            if self.stale_lists { ExpirationPolicy::Ignore } else { ExpirationPolicy::Enforce };
        let options = RevocationOptionsBuilder::new(lists).ok()?;
        Some(
            options
                .with_depth(RevocationCheckDepth::Chain)
                .with_status_policy(UnknownStatusPolicy::Deny)
                .with_expiration_policy(expiry)
                .build(),
        )
    }

    /// The authorities that vouch for `certificate`, one at least. One that
    /// states it revoked refuses it, whoever else vouches.
    pub fn vouching(
        self,
        authorities: &[Authority],
        certificate: &EndEntityCert<'_>,
        others: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<Vec<Arc<str>>, Insecure> {
        check_length(others)?;
        let judge = |authority: &Authority| match self.vouches(authority, certificate, others, now)
        {
            Ok(()) => Ok(authority.label.clone()),
            Err(why) => Err(why),
        };
        among(authorities.iter().map(judge))
    }
}

/// Who vouches among the `verdicts` of several authorities: none, for the most
/// telling reason one gave, or once one states a revocation.
pub(crate) fn among<T>(
    verdicts: impl Iterator<Item = Result<T, Insecure>>,
) -> Result<Vec<T>, Insecure> {
    let mut vouching = Vec::new();
    let mut refused = Insecure::Untrusted;
    for verdict in verdicts {
        match verdict {
            Ok(label) => vouching.push(label),
            Err(Insecure::Revoked) => return Err(Insecure::Revoked),
            Err(why) if refused == Insecure::Untrusted => refused = why,
            Err(_) => {}
        }
    }
    if vouching.is_empty() {
        return Err(refused);
    }
    Ok(vouching)
}
