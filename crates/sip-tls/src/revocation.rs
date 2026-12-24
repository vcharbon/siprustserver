//! [`RevocationCheck`]: whether an authority took back a certificate it issued,
//! as told by a module the operator chooses.

use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use tokio::sync::watch;

/// A path from a peer's certificate to an authority, sound in all but its
/// revocation.
#[derive(Debug)]
pub struct VerifiedPath<'a> {
    /// The label of the authority it ends at.
    pub authority: &'a str,
    /// The peer's certificate, then each that issued the one before it.
    pub certificates: &'a [CertificateDer<'a>],
    /// What issued the last of them.
    pub anchor: &'a TrustAnchor<'a>,
}

/// What a check tells of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Revocation {
    /// None of its certificates is revoked, or the check is not asked for that
    /// authority.
    Clear,
    /// It cannot tell.
    Unknown,
    Revoked,
}

/// Tells which paths hold a revoked certificate. It answers from memory: a
/// handshake waits for it on the listener's runtime, and a stranger who shows a
/// public certificate must make it fetch nothing.
pub trait RevocationCheck: Send + Sync {
    /// Refuses `authorities`, the labels of all that are trusted, where it is set
    /// for another: a misspelt label would leave one unchecked.
    fn check(&self, authorities: &[&str]) -> Result<(), String>;

    fn status(&self, path: &VerifiedPath<'_>, now: UnixTime) -> Revocation;

    /// Told each time an answer may have become [`Revocation::Revoked`]. Open
    /// connections are judged again then, and at no other time.
    fn changes(&self) -> watch::Receiver<u64>;
}
