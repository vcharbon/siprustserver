//! The verdict of the trusted authorities on a chain, one authority at a time.

use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, UnixTime};
use sip_net::stream::Insecure;
use webpki::{
    EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage,
    RequiredEkuNotFoundContext, VerifiedPath,
};

use crate::authority::Authority;
use crate::reason;
use crate::revocation::{self, Revocation, RevocationCheck};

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

/// What a certificate is shown for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// By a peer that connects.
    Peer(KeyUse),
    /// By a server connected to.
    Server,
}

impl ExtendedKeyUsageValidator for Purpose {
    fn validate(&self, stated: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        let mut present = Vec::new();
        for purpose in stated {
            present.push(purpose?.to_decoded_oid());
        }
        let states = |oid: &[usize]| present.iter().any(|stated| stated == oid);
        let as_server = states(KeyUsage::SERVER_AUTH_REPR);
        let allowed = match self {
            Self::Peer(KeyUse::Any) => true,
            Self::Peer(KeyUse::Authentication) => as_server || states(KeyUsage::CLIENT_AUTH_REPR),
            Self::Server => as_server,
        };
        if allowed || present.is_empty() {
            return Ok(());
        }
        let required = match self {
            Self::Peer(_) => KeyUsage::client_auth(),
            Self::Server => KeyUsage::server_auth(),
        };
        let context = RequiredEkuNotFoundContext { required, present };
        Err(webpki::Error::RequiredEkuNotFoundContext(context))
    }
}

/// The most certificates a peer may show with its own, and the most of one
/// name among them. The search for a path tries every order of them, so their
/// number is what a stranger can make it cost.
const OTHERS_MAX: usize = 4;
const NAMESAKES_MAX: usize = 2;

/// The most bytes a peer's certificates may take together: each is read again at
/// each step of that search.
const BYTES_MAX: usize = 32_768;

/// The certificates a peer showed, its own first, read once.
pub(crate) struct Shown<'a> {
    pub own: EndEntityCert<'a>,
    others: &'a [CertificateDer<'a>],
    /// Who each states it was issued by.
    issuers: Vec<Vec<u8>>,
}

impl<'a> Shown<'a> {
    /// Refused past what is searched for a path, or where the first does not
    /// read.
    pub fn read(
        first: &'a CertificateDer<'a>,
        others: &'a [CertificateDer<'a>],
    ) -> Result<Self, Insecure> {
        let bytes = others.iter().fold(first.len(), |sum, der| sum.saturating_add(der.len()));
        if others.len() > OTHERS_MAX || bytes > BYTES_MAX {
            return Err(Insecure::ChainTooLong);
        }
        let own = EndEntityCert::try_from(first).map_err(|e| reason::of_chain(&e))?;
        let above: Vec<_> =
            others.iter().filter_map(|der| EndEntityCert::try_from(der).ok()).collect();
        let namesakes = |one: &EndEntityCert<'_>| {
            above.iter().filter(|other| other.subject() == one.subject()).count()
        };
        if above.iter().any(|one| namesakes(one) > NAMESAKES_MAX) {
            return Err(Insecure::ChainTooLong);
        }
        let issuers = std::iter::once(own.issuer().to_vec())
            .chain(above.iter().map(|certificate| certificate.issuer().to_vec()))
            .collect();
        Ok(Self { own, others, issuers })
    }

    /// Those of `authorities` whose certificate one here says issued it. No
    /// other can vouch for the chain, and none is asked: a stranger who names no
    /// trusted authority costs no search.
    pub fn named<'b>(
        &'b self,
        authorities: &'b [Authority],
    ) -> impl Iterator<Item = &'b Authority> + 'b {
        authorities.iter().filter(|authority| authority.is_among(&self.issuers))
    }
}

/// What is asked of the revocation of a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    /// Of a new connection, once its peer proved the key: a chain it cannot be told
    /// of is refused, unless the settings accept it.
    Whether,
    /// Of an open one: such a chain passes. A list nobody renewed would end every
    /// connection at once. A check that fails is told as [`Insecure::Fault`].
    IfRevoked,
    /// Nothing: no answer changed since the last time, or the key is yet to be
    /// proved, and a stranger who replays a chain costs no reading of a list.
    Nothing,
}

/// How a chain is judged, whatever the authority.
#[derive(Clone)]
pub(crate) struct Judging {
    pub algorithms: WebPkiSupportedAlgorithms,
    pub purpose: Purpose,
    /// `None`: no revocation is looked for.
    pub revocation: Option<Arc<dyn RevocationCheck>>,
    /// Accepts a new peer whose revocation cannot be told.
    pub unknown_accepted: bool,
}

impl Judging {
    /// What the check tells of the verified `path` to `authority`; nothing where it
    /// fails.
    fn status(
        &self,
        authority: &Authority,
        path: &VerifiedPath<'_>,
        now: UnixTime,
    ) -> Option<Revocation> {
        let Some(check) = &self.revocation else { return Some(Revocation::Clear) };
        let above = path.intermediate_certificates().map(|certificate| certificate.der());
        let certificates: Vec<_> = std::iter::once(path.end_entity().der()).chain(above).collect();
        let path = revocation::VerifiedPath {
            authority: authority.label(),
            certificates: &certificates,
            anchor: path.anchor(),
        };
        catch_unwind(AssertUnwindSafe(|| check.status(&path, now))).ok()
    }

    /// Whether `authority` vouches at `now` for what is `shown`: by one path that
    /// is sound and not revoked, whatever others the peer shows and in whatever
    /// order. The verdict on revocation is kept apart from the TLS library's,
    /// which reports one reason among those of every path it tried.
    fn vouches(
        &self,
        authority: &Authority,
        shown: &Shown<'_>,
        now: UnixTime,
        asked: Asked,
    ) -> Result<(), Insecure> {
        let (worst, is_faulty) = (Cell::new(Revocation::Clear), Cell::new(false));
        let passes = asked == Asked::IfRevoked || self.unknown_accepted;
        let ask = |path: &VerifiedPath<'_>| {
            if asked == Asked::Nothing {
                return Ok(());
            }
            let told = self.status(authority, path, now);
            is_faulty.set(is_faulty.get() || told.is_none());
            let told = told.unwrap_or(Revocation::Unknown);
            worst.set(worst.get().max(told));
            match told {
                Revocation::Clear => Ok(()),
                Revocation::Unknown if passes => Ok(()),
                _ => Err(webpki::Error::UnknownRevocationStatus),
            }
        };
        let path = shown.own.verify_for_usage(
            self.algorithms.all,
            authority.anchors(),
            shown.others,
            now,
            self.purpose,
            None,
            Some(&ask),
        );
        if is_faulty.get() && asked == Asked::IfRevoked && worst.get() != Revocation::Revoked {
            return Err(Insecure::Fault);
        }
        match (path, worst.get()) {
            (Ok(_), told) => {
                if told == Revocation::Unknown && asked == Asked::Whether {
                    let label = authority.label();
                    tracing::warn!(authority = %label, "a peer is let in, its revocation unknown");
                }
                Ok(())
            }
            (Err(_), Revocation::Revoked) => Err(Insecure::Revoked),
            (Err(_), Revocation::Unknown) => Err(Insecure::RevocationUnknown),
            (Err(why), Revocation::Clear) => Err(reason::of_chain(&why)),
        }
    }

    /// The authorities that vouch for what is `shown`, one at least; else a
    /// revocation, or the first reason one gave.
    pub fn vouching(
        &self,
        authorities: &[Authority],
        shown: &Shown<'_>,
        now: UnixTime,
        asked: Asked,
    ) -> Result<Vec<Arc<str>>, Insecure> {
        let (mut vouching, mut refused) = (Vec::new(), Insecure::Untrusted);
        for authority in shown.named(authorities) {
            match self.vouches(authority, shown, now, asked) {
                Ok(()) => vouching.push(authority.label().clone()),
                Err(Insecure::Fault) => return Err(Insecure::Fault),
                Err(Insecure::Revoked) => refused = Insecure::Revoked,
                Err(why) if refused == Insecure::Untrusted => refused = why,
                Err(_) => {}
            }
        }
        if vouching.is_empty() {
            return Err(refused);
        }
        Ok(vouching)
    }
}

#[cfg(test)]
#[path = "judging_tests.rs"]
mod tests;
