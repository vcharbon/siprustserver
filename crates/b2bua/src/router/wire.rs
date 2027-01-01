//! The router's one way to the transaction layer ([`Wire`]). On a worker
//! whose relay secures media, a message that states a key goes through only
//! when it leaves on a leg of a call ([`toward`], [`seed_over`]), and with no
//! other key than one granted for the side that leg faces, in the place of
//! its handle (ADR-0095). Any other message that states one is stopped: it is
//! not sent, a final leaving another in its place ([`stand_in`]), it is
//! counted, and the call it is of ends. Elsewhere every message goes through
//! as it is.

#[cfg(not(feature = "media"))]
mod plain;
#[cfg(feature = "media")]
mod sealed;
#[cfg(feature = "media")]
mod stand_in;

#[cfg(all(test, not(feature = "media")))]
pub(super) use plain::sealing_none;
#[cfg(not(feature = "media"))]
pub(super) use plain::{may_leave, seed_over, stand_in, toward, Toward, Wire};
#[cfg(all(test, feature = "media"))]
pub(super) use sealed::sealing_none;
#[cfg(feature = "media")]
pub use sealed::Wire;
#[cfg(feature = "media")]
pub(super) use sealed::{may_leave, seed_over, toward, Toward};
#[cfg(feature = "media")]
pub(super) use stand_in::stand_in;
