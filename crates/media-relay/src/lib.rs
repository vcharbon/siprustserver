//! media-relay — a media relay on a [`sip_net::SignalingNetwork`].
//!
//! [`spawn`] starts the relay task, the one owner of a
//! [`media_relay_core::Relay`]. Allocating a side binds its port pair through
//! `bind_udp`, passing over a pair the network refuses for the next free one;
//! releasing the session unbinds it before the release answers. Each datagram
//! a port's current bind receives goes to the core with the `tokio::time`
//! instant its reader read it at, and what the core decides is sent from the
//! port it names. Commands go before datagrams queued beside them. The task
//! sleeps until the core's next inactivity deadline, feeds the core the
//! datagrams queued by then, and hands each notice out on the channel
//! [`spawn`] returns. A notice is due when the relay forwarded no datagram of
//! the session, RTP or RTCP, for the configured inactivity time. A datagram
//! read at the instant the notice is due may be forwarded after the notice
//! was raised: the notice stands, and the session is notified once.
//!
//! Over the simulated fabric under a paused clock it is the relay of the
//! paused-clock tests; over real UDP it is the same code.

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

mod actor;
mod bound;
mod handle;
mod ledger;
mod notice;

pub use actor::spawn;
pub use handle::{AllocateFailure, ExpectFarFailure, RelayClosed, RelayHandle, RelayStatus};
pub use ledger::Names;
pub use notice::RelayNotice;
