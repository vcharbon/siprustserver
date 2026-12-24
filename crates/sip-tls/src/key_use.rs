//! [`KeyUse`]: what the uses a certificate states for its key must allow (the
//! extended key usage of RFC 5280 §4.2.1.12).

use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use webpki::{ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage, RequiredEkuNotFoundContext};

/// Which uses are accepted of the certificates of a path, the peer's own and
/// those of the authorities between it and the trusted one. RFC 5924 leaves it to
/// local policy.
#[derive(Clone, Default)]
pub enum KeyUse {
    /// Any, stated or not, of any of them: customers' certificates are issued for
    /// many uses.
    #[default]
    Any,
    /// Authentication, by each that states any: as a server for a peer connected
    /// to, as a client or a server for one that connects, since public
    /// authorities issue certificates for servers alone.
    Authentication,
    /// Those this policy accepts.
    Judged(Arc<dyn KeyUsePolicy>),
}

/// What one certificate of a path states its key is for.
#[derive(Debug, Clone, Copy)]
pub struct StatedUses<'a> {
    /// The label of the authority the path is to end at.
    pub authority: &'a str,
    /// Whether it is the peer's own; else that of an authority under
    /// [`authority`](Self::authority).
    pub is_own: bool,
    /// Whether the peer is a server this side connects to.
    pub is_server: bool,
    /// The object identifiers it states, `[1, 3, 6, 1, 5, 5, 7, 3, 20]` for the SIP
    /// domains of RFC 5924. Empty where it states none, which allows any.
    pub purposes: &'a [Vec<usize>],
}

/// Accepts or refuses a certificate by the uses it states.
///
/// It is asked of each certificate of a path, before the peer proved that it holds
/// the key, and again as long as the connection is open. It must not block. One that
/// panics refuses the certificate.
pub trait KeyUsePolicy: Send + Sync {
    fn accepts(&self, stated: &StatedUses<'_>) -> bool;
}

impl KeyUse {
    fn accepts(&self, stated: &StatedUses<'_>) -> bool {
        let states = |oid: &[usize]| stated.purposes.iter().any(|purpose| purpose == oid);
        match self {
            Self::Any => true,
            Self::Authentication => {
                stated.purposes.is_empty()
                    || states(KeyUsage::SERVER_AUTH_REPR)
                    || (!stated.is_server && states(KeyUsage::CLIENT_AUTH_REPR))
            }
            Self::Judged(policy) => {
                catch_unwind(AssertUnwindSafe(|| policy.accepts(stated))).unwrap_or(false)
            }
        }
    }
}

/// The uses of the certificates of one search for a path, as the TLS library reads
/// them: the peer's own first, once, then its issuers.
pub(crate) struct Uses<'a> {
    key_use: &'a KeyUse,
    authority: &'a str,
    is_server: bool,
    is_own: Cell<bool>,
}

impl<'a> Uses<'a> {
    /// For one search, of a path to `authority`.
    pub fn new(key_use: &'a KeyUse, authority: &'a str, is_server: bool) -> Self {
        Self { key_use, authority, is_server, is_own: Cell::new(true) }
    }
}

impl ExtendedKeyUsageValidator for Uses<'_> {
    fn validate(&self, stated: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        let is_own = self.is_own.replace(false);
        let mut present = Vec::new();
        for purpose in stated {
            present.push(purpose?.to_decoded_oid());
        }
        let (authority, is_server) = (self.authority, self.is_server);
        let uses = StatedUses { authority, is_own, is_server, purposes: &present };
        if self.key_use.accepts(&uses) {
            return Ok(());
        }
        let required = if is_server { KeyUsage::server_auth() } else { KeyUsage::client_auth() };
        let context = RequiredEkuNotFoundContext { required, present };
        Err(webpki::Error::RequiredEkuNotFoundContext(context))
    }
}
