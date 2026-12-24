//! The verdict of the trusted authorities on a chain, one authority at a time.

use std::sync::Arc;

use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, UnixTime};
use sip_net::stream::Insecure;
use webpki::{
    CertRevocationList, EndEntityCert, ExpirationPolicy, ExtendedKeyUsageValidator,
    KeyPurposeIdIter, KeyUsage, RequiredEkuNotFoundContext, RevocationCheckDepth,
    RevocationOptionsBuilder, UnknownStatusPolicy,
};

use crate::authority::Authority;
use crate::reason;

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

/// The most certificates a peer may show with its own. The search for a path
/// tries every order of them, so their number is what a stranger can make it
/// cost: with 4 it is some milliseconds, with 8 it was seconds.
const OTHERS_MAX: usize = 4;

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
            return Err(Insecure::Untrusted);
        }
        let own = EndEntityCert::try_from(first).map_err(|e| reason::of_chain(&e))?;
        let above = others.iter().filter_map(|der| EndEntityCert::try_from(der).ok());
        let issuers = std::iter::once(own.issuer().to_vec())
            .chain(above.map(|certificate| certificate.issuer().to_vec()))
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

/// What becomes of a chain whose revocation cannot be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Untold {
    /// It is refused.
    Refused,
    /// It is judged by all else. An open connection is: a list nobody renewed
    /// would end every one it covers.
    Passed,
}

/// What the revocation lists asked must tell.
#[derive(Clone, Copy)]
enum Asked {
    /// Of every certificate below the authority, by a list not out of date
    /// unless `stale` ones are taken.
    OfEach { stale: bool },
    /// Who is revoked, out of date or not; nothing of what they do not cover.
    WhoIsRevoked,
}

/// How a chain is judged, whatever the authority.
#[derive(Clone, Copy)]
pub(crate) struct Judging {
    pub algorithms: WebPkiSupportedAlgorithms,
    pub purpose: Purpose,
    /// A revocation list past its next update still tells who is not revoked.
    pub stale_lists: bool,
}

impl Judging {
    fn verify(
        self,
        authority: &Authority,
        shown: &Shown<'_>,
        now: UnixTime,
        (lists, asked): (&[&CertRevocationList<'_>], Asked),
    ) -> Result<(), Insecure> {
        let (unknown, expiry) = match asked {
            Asked::OfEach { stale: false } => {
                (UnknownStatusPolicy::Deny, ExpirationPolicy::Enforce)
            }
            Asked::OfEach { stale: true } => (UnknownStatusPolicy::Deny, ExpirationPolicy::Ignore),
            Asked::WhoIsRevoked => (UnknownStatusPolicy::Allow, ExpirationPolicy::Ignore),
        };
        let options = RevocationOptionsBuilder::new(lists).ok().map(|options| {
            options
                .with_depth(RevocationCheckDepth::Chain)
                .with_status_policy(unknown)
                .with_expiration_policy(expiry)
                .build()
        });
        let path = shown.own.verify_for_usage(
            self.algorithms.all,
            authority.anchors(),
            shown.others,
            now,
            self.purpose,
            options,
            None,
        );
        path.map(|_| ()).map_err(|e| reason::of_chain(&e))
    }

    /// Whether `authority` vouches at `now` for what is `shown`. The search ends
    /// at the first certificate no list tells of, before the lists that would
    /// tell of the others, so each list is then asked alone: one that does not
    /// serve hides no revocation another states.
    fn vouches(
        self,
        authority: &Authority,
        shown: &Shown<'_>,
        now: UnixTime,
        untold: Untold,
    ) -> Result<(), Insecure> {
        let lists = authority.lists();
        let of_each = Asked::OfEach { stale: self.stale_lists };
        let first = self.verify(authority, shown, now, (&lists, of_each));
        if first != Err(Insecure::RevocationUnknown) {
            return first;
        }
        let revokes = |list: &&CertRevocationList<'_>| {
            let alone = self.verify(authority, shown, now, (&[*list], Asked::WhoIsRevoked));
            alone == Err(Insecure::Revoked)
        };
        if lists.iter().any(revokes) {
            return Err(Insecure::Revoked);
        }
        match untold {
            Untold::Refused => first,
            Untold::Passed => self.verify(authority, shown, now, (&[], Asked::WhoIsRevoked)),
        }
    }

    /// The authorities that vouch for what is `shown`, one at least. One that
    /// states it revoked refuses it, whoever else vouches.
    pub fn vouching(
        self,
        authorities: &[Authority],
        shown: &Shown<'_>,
        now: UnixTime,
        untold: Untold,
    ) -> Result<Vec<Arc<str>>, Insecure> {
        let judge = |authority: &Authority| {
            self.vouches(authority, shown, now, untold).map(|()| authority.label().clone())
        };
        among(shown.named(authorities).map(judge))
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

#[cfg(test)]
#[path = "judging_tests.rs"]
mod tests;
