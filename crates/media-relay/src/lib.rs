//! media-relay — a media relay on a [`sip_net::SignalingNetwork`].
//!
//! [`spawn`] starts two kinds of task (ADR-0093). The **control task** holds
//! the [`media_relay_core::Directory`]: it takes the commands in order,
//! binds a side's port pair through `bind_udp` when the side is allocated,
//! passing over a pair the network refuses for the next free one, and
//! unbinds a session's before its release answers. A **media owner** holds
//! the [`media_relay_core::MediaSessions`] of its sessions, and is the only
//! task that reads or writes them: each datagram a port's current bind
//! receives goes to the session's owner with the `tokio::time` instant it
//! arrived at, and is sent from the port the core names.
//!
//! A session costs another nothing but its share of the processor. A
//! datagram waits at its own port, in a room bounded in datagrams and in
//! bytes, and the owner takes
//! the ports in turns: a flooded port drops its own surplus. A bind holds
//! the control task alone, and a send that cannot be made at once fails. A
//! panic in a step made for one session, or a port that receives no more,
//! ends that session: its ports are freed and its
//! [`Notice::Gone`](media_relay_core::Notice::Gone) goes out. The datagrams
//! dropped are counted ([`RelayStatus`]).
//!
//! On a current-thread runtime a command goes before the datagrams queued
//! beside it. On any, no datagram of a session leaves once its release is
//! answered.
//!
//! An owner sleeps until its sessions' next inactivity deadline, feeds the
//! core the datagrams queued by then, and has each notice handed out on the
//! channel [`spawn`] returns. A notice is due when the relay forwarded no
//! datagram of the session, RTP or RTCP, for the configured inactivity time.
//! A datagram that arrives at the instant the notice is due may be forwarded
//! after the notice was raised: the notice stands, and the session is notified
//! once.
//!
//! Each notice goes out as a [`RelayNotice`], with the name its session was
//! opened under and the notice address last stated with one of its far
//! addresses, the address of the node that last commanded it; the relay
//! keeps that address only while it holds the session. The feature `testkit`
//! gives a handle `expire`, which lets a session go as a panic does.
//!
//! Over the simulated fabric under a paused clock it is the relay of the
//! paused-clock tests; over real UDP it is the same code.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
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

mod bound;
mod contained;
mod control;
mod handle;
mod launch;
mod ledger;
mod notice;
mod owner;
mod room;
mod sockets;

pub use handle::{AllocateFailure, ExpectFarFailure, RelayClosed, RelayHandle, RelayStatus};
pub use launch::{spawn, spawn_with_owners};
pub use ledger::Names;
pub use notice::RelayNotice;
pub use sockets::MediaSockets;
