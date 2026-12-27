//! The driver's per-call randomness: the id-seed windows, the minted
//! correlation tokens and the mix pick's generator.

use std::sync::atomic::{AtomicU64, Ordering};

/// Process-wide per-call id-seed source: a unique 100k-wide window per call so a
/// fresh binder (whose `Ids` restart at 1) never mints Call-IDs colliding with
/// another in-flight or prior call against the same stateful SUT.
pub(super) fn next_seed(base: u64) -> u64 {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    base.wrapping_add(SERIAL.fetch_add(1, Ordering::Relaxed).wrapping_mul(100_000)).max(1)
}

/// A random per-call correlation token, formatted as a valid SIP user-part.
pub(super) fn mint_token() -> String {
    format!("lg{}", uuid::Uuid::new_v4().simple())
}

/// A random token for a run whose `nonce` it names, short enough that a Call-ID
/// of it, an element's own prefix added, stays under 64 characters with the
/// default run name: an element may cut a longer one.
pub(super) fn mint_token_of(nonce: &str) -> String {
    let random = uuid::Uuid::new_v4().as_u64_pair().0;
    format!("lg{random:016x}.{nonce}")
}

pub(super) fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}
