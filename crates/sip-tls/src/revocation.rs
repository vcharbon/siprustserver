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
/// connection waits for it, and none must make it fetch anything.
pub trait RevocationCheck: Send + Sync {
    /// Refuses `authorities`, the labels of all that are trusted, where it is set
    /// for another: a misspelt label would leave one unchecked.
    fn check(&self, authorities: &[&str]) -> Result<(), String>;

    /// Called on a thread that may block, for three connections of an authority at
    /// once on each listener. It must return: until it does, other connections of
    /// that authority wait, and so does the runtime where it stops.
    fn status(&self, path: &VerifiedPath<'_>, now: UnixTime) -> Revocation;

    /// Told each time an answer may have become [`Revocation::Revoked`]. Open
    /// connections are asked about again then, and as the settings change. Called
    /// where [`status`](Self::status) is.
    fn changes(&self) -> watch::Receiver<u64>;
}
