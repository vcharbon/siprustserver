//! TLS for the connections of a SIP listener (RFC 3261 §26.3.1), as the
//! [`Securing`](sip_net::stream::Securing) a stream endpoint takes.
//!
//! [`Tls`] authenticates both sides. A peer that connects is known in three
//! steps, none of which another replaces: its certificate chains to a stated
//! [`Authority`] and it holds the key; a [`PeerPolicy`] names it from that
//! certificate; the endpoint then lets its messages in. Whether a certificate was
//! revoked is asked of a [`RevocationCheck`] where one is set. A peer connected to is
//! one configured [`Destination`], and proves the name configured for it. Where it
//! is stated by a name, a [`NameLookup`] tells its addresses.
//!
//! The settings ([`TlsSettings`]) are checked whole before they serve, at the
//! start and at each [`Tls::replace`], and every open connection is judged again
//! under the new ones.
//!
//! Sessions are never resumed: a resumed one would skip the certificate.

#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

mod authority;
mod certificate;
mod crypto;
mod destination;
mod dialled;
mod judging;
mod key_use;
mod known_addresses;
mod lists;
mod met;
mod names;
mod own;
mod policy;
mod reason;
mod revocation;
mod served;
mod settings;
mod stream;
mod tls;
mod turns;
mod verifier;
mod watched;

pub use authority::Authority;
pub use destination::{Destination, Place};
pub use key_use::{KeyUse, KeyUsePolicy, StatedUses};
pub use known_addresses::{KnownAddresses, RecentPeers};
pub use lists::{ListSource, ListedAuthority, Renewal, RevocationLists};
pub use names::{Answer, NameLookup, Service};
pub use own::OwnCertificate;
pub use policy::{NamedPeers, PeerEntry, PeerPolicy};
pub use revocation::{Revocation, RevocationCheck, VerifiedPath};
pub use settings::{SettingsRefused, TlsSettings};
pub use tls::Tls;
