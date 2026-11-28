//! media-anchor — a [`media_relay`] relay as the B2BUA's media anchor
//! ([`b2bua::anchor::AnchorPort`]).
//!
//! A call's allocation takes one relay session, named by a counter this
//! anchor keeps, and both of its sides: side A faces the caller, side B every
//! party the call dials. It answers with the relay's address of each side,
//! its IP and the side's RTP port. A failed side B releases side A first.
//!
//! The B2BUA's commands go to one task, which runs them against the relay in
//! the order they were handed over: a side's far address is stated with its
//! RTCP on the port above (RFC 3550 §11), and a release unbinds the session.
//! What the relay refuses is counted ([`RelayAnchor::refused`]); nothing is
//! answered to the call.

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

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use b2bua::anchor::{AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused};
use media_relay::RelayHandle;
use media_relay_core::{SessionId, Side};
use tokio::sync::mpsc;

/// A relay driven as a media anchor. Clones share the relay, the session
/// counter and the command task.
#[derive(Debug, Clone)]
pub struct RelayAnchor {
    relay: RelayHandle,
    ip: IpAddr,
    next: Arc<AtomicU64>,
    commands: mpsc::UnboundedSender<AnchorCommand>,
    refused: Arc<AtomicU64>,
}

impl RelayAnchor {
    /// An anchor on `relay`, whose ports are on `ip`, its command task
    /// spawned; the task ends when the last clone is dropped.
    pub fn spawn(relay: RelayHandle, ip: IpAddr) -> Self {
        let (commands, queue) = mpsc::unbounded_channel();
        let refused = Arc::new(AtomicU64::new(0));
        tokio::spawn(commands::run(relay.clone(), queue, refused.clone()));
        Self { relay, ip, next: Arc::new(AtomicU64::new(1)), commands, refused }
    }

    /// The commands the relay refused or could not take: a far address on
    /// its own IPs or on port 0, a session it does not hold, a session name
    /// it never gave, a relay closed.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(self.ip, port)
    }
}

#[async_trait]
impl AnchorPort for RelayAnchor {
    async fn allocate(&self, _call_ref: &str) -> Result<AnchorGrant, AnchorRefused> {
        let session = SessionId(self.next.fetch_add(1, Ordering::Relaxed));
        let a = self.relay.allocate(session, Side::A).await;
        let a = a.map_err(|e| AnchorRefused(e.to_string()))?;
        let b = match self.relay.allocate(session, Side::B).await {
            Ok(b) => b,
            Err(e) => {
                let _ = self.relay.release(session).await;
                return Err(AnchorRefused(e.to_string()));
            }
        };
        Ok(AnchorGrant {
            session: session.0.to_string(),
            caller: self.at(a.rtp),
            callee: self.at(b.rtp),
        })
    }

    fn command(&self, command: AnchorCommand) {
        if self.commands.send(command).is_err() {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
    }
}
