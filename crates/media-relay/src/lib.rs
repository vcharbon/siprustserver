//! media-relay — a media relay on a [`sip_net::SignalingNetwork`].
//!
//! [`spawn`] starts three kinds of task (ADR-0093). The **control task** holds
//! the [`media_relay_core::Directory`]: it takes the commands in order,
//! binds a side's port pair through `bind_udp` when the side is allocated,
//! passing over a pair the network refuses for the next free one, and
//! unbinds a session's before its release answers. A **media owner** holds
//! the [`media_relay_core::MediaSessions`] of its sessions, on one thread, and
//! its own task raises their notices. Each port has a **port task** on its
//! owner's thread: it receives a datagram, has the owner decide it, sends it
//! from the port the core names, and reads the next.
//!
//! A session costs another nothing but its share of the processor. A
//! datagram waits at its own port, unread: in its socket's receive buffer on
//! [`MediaSockets`], in a queue bounded in datagrams and in bytes on a network
//! that keeps one. A port has a few datagrams in a row, then its owner's other
//! ports have theirs, so a flooded port drops its own surplus. A bind holds
//! the control task alone, and a send that cannot be made at once fails. A
//! panic in a step made for one session, or a port that receives no more,
//! ends that session: its ports are freed and its
//! [`Notice::Gone`](media_relay_core::Notice::Gone) goes out. The datagrams
//! dropped are counted ([`RelayStatus`]).
//!
//! On a current-thread runtime a command goes before the datagrams that arrive
//! behind it. What waited at a side's ports is decided before a statement of
//! its far address, under the address before. On any runtime, no datagram of a
//! session leaves once its release is answered.
//!
//! A side may be opened secured ([`RelayHandle::open_secured`]): the relay draws
//! its keys, one for each suite asked, grants them, and ends SRTP and SRTCP there
//! (RFC 3711). A statement of the side names the one in use and gives its party's;
//! a renewal draws others. A datagram is opened as it is decided and sealed as it
//! is sent: one that waits in between is in the clear, and is not sent if its
//! side's keys changed meanwhile.
//!
//! An owner sleeps until its sessions' next inactivity deadline, decides what
//! waits at the ports of each session whose notice is due, and has each notice
//! handed out on the channel [`spawn`] returns. A notice is due when the relay
//! forwarded no datagram of the session, RTP or RTCP, for the configured
//! inactivity time. A datagram that arrives at the instant the notice is due
//! may be forwarded after the notice was raised: the notice stands, and the
//! datagram starts the inactivity time anew.
//!
//! Each notice goes out as a [`RelayNotice`], with the name its session was
//! opened under and the notice address last stated with one of its far
//! addresses, the address of the node that last commanded it; the relay
//! keeps that address only while it holds the session. The feature `testkit`
//! gives a handle `expire`, which lets a session go as a panic does, and
//! `on_owner_of`, which runs a test's step on an owner's thread.
//!
//! Over the simulated fabric under a paused clock it is the relay of the
//! paused-clock tests; over real UDP, on [`MediaSockets`], it is the same code.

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
mod grants;
mod handle;
mod hosting;
mod launch;
mod ledger;
mod notice;
mod owner;
mod owner_task;
mod port;
mod room;
mod sockets;

pub use grants::{GrantedKey, SideGrant, StatedKeys};
pub use handle::{
    AllocateFailure, ExpectFarFailure, InterfaceStatus, LastCounts, NoKey, RelayClosed,
    RelayHandle, RelayStatus, RenewFailure,
};
pub use launch::{spawn, spawn_with_owners};
pub use ledger::Names;
pub use notice::RelayNotice;
pub use sockets::MediaSockets;
