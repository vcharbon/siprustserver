//! The order the datagrams one endpoint owes again in one instant go in.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::SocketAddr;

/// `due` ordered by a hash of each datagram's bytes: the same order for the
/// same datagrams in every process, and, by the Call-ID they carry, another
/// one on another call.
pub(super) fn by_content(mut due: Vec<(Vec<u8>, SocketAddr)>) -> Vec<(Vec<u8>, SocketAddr)> {
    due.sort_by_cached_key(|(wire, _)| {
        let mut hasher = DefaultHasher::new();
        wire.hash(&mut hasher);
        hasher.finish()
    });
    due
}
