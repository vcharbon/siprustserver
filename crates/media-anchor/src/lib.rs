//! media-anchor — a [`media_relay`] relay as the B2BUA's media anchor
//! ([`b2bua::anchor::AnchorPort`]).
//!
//! A session is the B2BUA's to name ([`b2bua::anchor::session_name`]): its
//! relay id is drawn from the name alone (`session_id`), so every anchor on
//! one relay, whichever node it serves, knows a session by its name. A call's
//! allocation takes both sides of the session so named: side A faces the
//! caller, side B every party the call dials. An allocation repeated under
//! one name answers the sides the relay holds for it. It answers with the
//! relay's address of each side, its IP and the side's RTP port. A failed
//! side B releases side A first.
//!
//! The B2BUA's commands go to one task, which runs them against the relay in
//! the order they were handed over: a side's far address is stated with its
//! RTCP on the port above (RFC 3550 §11), and a release unbinds the session,
//! whichever anchor allocated it; a repeated release, or one of a name the
//! relay holds no session for, frees nothing. What the relay refuses is
//! counted ([`RelayAnchor::refused`]), and so is a side whose party names no
//! address ([`RelayAnchor::unaddressed`]); nothing is answered to the call.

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

mod commands;
mod session_id;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use async_trait::async_trait;
use b2bua::anchor::{AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused};
use commands::Counters;
use media_relay::RelayHandle;
use media_relay_core::{SessionId, Side};
use tokio::sync::mpsc;

/// A relay driven as a media anchor. Clones share the relay and the command
/// task.
#[derive(Debug, Clone)]
pub struct RelayAnchor {
    relay: RelayHandle,
    ip: IpAddr,
    pair: Arc<str>,
    commands: mpsc::UnboundedSender<AnchorCommand>,
    counters: Arc<Counters>,
}

impl RelayAnchor {
    /// An anchor on `relay`, the relay pair named `pair`, whose ports are on
    /// `ip`, its command task spawned; the task ends when the last clone is
    /// dropped. Every anchor on one relay is given its one pair name.
    pub fn spawn(relay: RelayHandle, ip: IpAddr, pair: impl Into<Arc<str>>) -> Self {
        let (commands, queue) = mpsc::unbounded_channel();
        let counters = Arc::new(Counters::default());
        tokio::spawn(commands::run(relay.clone(), queue, counters.clone()));
        Self { relay, ip, pair: pair.into(), commands, counters }
    }

    /// The commands the relay refused or could not take: a far address on
    /// its own IPs or on port 0, a side of a session it does not hold, a
    /// relay closed.
    pub fn refused(&self) -> u64 {
        self.counters.refused.load(Ordering::Relaxed)
    }

    /// The times a side's party named a domain (RFC 4566 §5.7) rather than
    /// an address the relay can send to: that side keeps the far address it
    /// held, and its party's stream carries no media through the relay.
    pub fn unaddressed(&self) -> u64 {
        self.counters.unaddressed.load(Ordering::Relaxed)
    }

    /// The relay's id of the session named `name`.
    pub fn relay_session(name: &str) -> SessionId {
        session_id::of(name)
    }

    fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(self.ip, port)
    }
}

#[async_trait]
impl AnchorPort for RelayAnchor {
    fn pair(&self) -> &str {
        &self.pair
    }

    async fn allocate(&self, session: &str) -> Result<AnchorGrant, AnchorRefused> {
        let session = session_id::of(session);
        let a = self.relay.allocate(session, Side::A).await;
        let a = a.map_err(|e| AnchorRefused(e.to_string()))?;
        let b = match self.relay.allocate(session, Side::B).await {
            Ok(b) => b,
            Err(e) => {
                let _ = self.relay.release(session).await;
                return Err(AnchorRefused(e.to_string()));
            }
        };
        Ok(AnchorGrant { caller: self.at(a.rtp), callee: self.at(b.rtp) })
    }

    fn command(&self, command: AnchorCommand) {
        if self.commands.send(command).is_err() {
            self.counters.refused.fetch_add(1, Ordering::Relaxed);
        }
    }
}
