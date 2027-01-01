//! media-anchor — a [`media_relay`] relay as the B2BUA's media port
//! ([`b2bua::anchor::AnchorPort`]).
//!
//! A session is the B2BUA's to name ([`b2bua::anchor::session_name`]): its
//! relay id is drawn from the name alone (`session_id`), so every port on
//! one relay, whichever node it serves, knows a session by its name, and the
//! relay keeps the name, while it holds the session, for its listing and its
//! probe. An `Open` takes both
//! sides of the session so named: side A faces the caller, side B every
//! party the call dials. An `Open` repeated under one name answers the sides
//! the relay holds for it. It answers with the relay's address of each
//! side, its IP and the side's RTP port. A failed side B releases side A
//! first.
//!
//! A side is opened as it is asked or refused: secured where the port serves that
//! ([`RelayAnchor::securing`]), on an interface it serves
//! ([`RelayAnchor::serving`]). A secured side is granted the keys the relay drew
//! for it, the same to an `Open` repeated, others to a `Renew`, and is stated under
//! the one of them the command names, by its name and its value, with its party's.
//! One asked otherwise than it is held is refused, the session staying as it is.
//!
//! Each command the B2BUA sends is run against the relay as it is sent: a
//! side's far address is stated with the RTCP address and the direction the
//! command names, so the relay withholds RTP from a party that receives
//! nothing, and a release unbinds the session, whichever port opened it, and
//! answers its report; a repeated release, or one of a name the relay holds
//! no session for, answers that nothing was held. The notice address a far
//! address names is the one the relay's notices of the session carry from
//! then on ([`media_relay::RelayNotice`]), and [`NoticeForwarder`] delivers
//! each notice of a session gone to the worker at that address. What the
//! relay refuses or cannot take is counted ([`RelayAnchor::refused`]), a far
//! address of a session it does not hold apart ([`RelayAnchor::not_held`]),
//! and so is a side whose party names no address
//! ([`RelayAnchor::unaddressed`]).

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
mod forward;
mod session_id;

pub use forward::NoticeForwarder;

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, GrantedKeys, Open, OpenSide,
    Probe, RelayKey, Renew, SideSecurity, Unreachable,
};
use commands::Counters;
use media_relay::{AllocateFailure, GrantedKey, RelayClosed, RelayHandle};
use media_relay_core::{SessionId, Side};
use srtp::Suite;

/// The names of interface a port takes.
#[derive(Debug)]
enum Interfaces {
    Named(BTreeSet<String>),
    Every,
}

/// A relay driven as a media port, its sides in the clear and on no interface of
/// a name, unless it is made to serve more: what it does not serve it refuses.
/// Clones share the relay and the counters.
#[derive(Debug, Clone)]
pub struct RelayAnchor {
    relay: RelayHandle,
    ip: IpAddr,
    pair: Arc<str>,
    secures: bool,
    interfaces: Arc<Interfaces>,
    counters: Arc<Counters>,
}

impl RelayAnchor {
    /// A port on `relay`, the relay pair named `pair`, whose ports are on
    /// `ip`. Every port on one relay is given its one pair name.
    pub fn new(relay: RelayHandle, ip: IpAddr, pair: impl Into<Arc<str>>) -> Self {
        let interfaces = Arc::new(Interfaces::Named(BTreeSet::new()));
        let counters = Arc::default();
        Self { relay, ip, pair: pair.into(), secures: false, interfaces, counters }
    }

    /// This port, granting secured sides too
    /// ([`secures_media`](AnchorPort::secures_media)).
    pub fn securing(self) -> Self {
        Self { secures: true, ..self }
    }

    /// This port, a side named one of `interfaces` being served on the one
    /// address it has.
    pub fn serving<I: Into<String>>(self, interfaces: impl IntoIterator<Item = I>) -> Self {
        let named = interfaces.into_iter().map(Into::into).collect();
        Self { interfaces: Arc::new(Interfaces::Named(named)), ..self }
    }

    /// This port, a side of any interface being served on the one address it has:
    /// a simulated relay's, whose host tells no interface from another.
    pub fn serving_every_interface(self) -> Self {
        Self { interfaces: Arc::new(Interfaces::Every), ..self }
    }

    /// The commands the relay refused or could not take: a far address on
    /// its own IPs or on port 0, a relay closed.
    pub fn refused(&self) -> u64 {
        self.counters.refused.load(Ordering::Relaxed)
    }

    /// The far addresses stated for a session the relay does not hold,
    /// answered not held: one released by another hand, or never opened.
    /// A release of a session not held is in no count.
    pub fn not_held(&self) -> u64 {
        self.counters.not_held.load(Ordering::Relaxed)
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

    /// The suites a side asked as `side` is keyed under, where this port serves
    /// what it asks.
    fn served(&self, side: &OpenSide) -> Result<Vec<Suite>, AnchorRefused> {
        if let Some(name) = side.interface.as_deref().filter(|name| !self.serves(name)) {
            return Err(AnchorRefused(format!("the relay serves no interface {name:?}")));
        }
        self.suites(&side.security)
    }

    fn serves(&self, interface: &str) -> bool {
        match &*self.interfaces {
            Interfaces::Named(served) => served.contains(interface),
            Interfaces::Every => true,
        }
    }

    fn suites(&self, security: &SideSecurity) -> Result<Vec<Suite>, AnchorRefused> {
        let Some(asked) = security.suites() else { return Ok(Vec::new()) };
        if !self.secures {
            return Err(AnchorRefused("the relay secures no side".to_owned()));
        }
        let suites = asked.iter().map(|suite| Suite::from_name(suite.name()));
        let suites = suites.collect::<Option<Vec<_>>>().filter(|suites| !suites.is_empty());
        suites.ok_or_else(|| AnchorRefused("a suite the relay does not serve".to_owned()))
    }
}

/// What `grant` is to the B2BUA.
fn keys(granted: Vec<GrantedKey>) -> Vec<RelayKey> {
    granted.into_iter().map(|GrantedKey { tag, key }| RelayKey { tag, key }).collect()
}

/// The relay closed: no command reaches it.
fn closed(closed: RelayClosed) -> Unreachable {
    Unreachable(closed.to_string())
}

#[async_trait]
impl AnchorPort for RelayAnchor {
    fn pair(&self) -> &str {
        &self.pair
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        let name = open.session.as_str();
        let session = session_id::of(name);
        let (caller, callee) = (self.served(&open.caller)?, self.served(&open.callee)?);
        let a = self.relay.open_secured(session, name, Side::A, &caller).await;
        let a = a.map_err(|e| AnchorRefused(e.to_string()))?;
        let b = match self.relay.open_secured(session, name, Side::B, &callee).await {
            Ok(b) => b,
            Err(held @ (AllocateFailure::HeldOtherwise | AllocateFailure::OtherName)) => {
                return Err(AnchorRefused(held.to_string()));
            }
            Err(e) => {
                let _ = self.relay.release(session).await;
                return Err(AnchorRefused(e.to_string()));
            }
        };
        let granted = AnchorGrant::plain(self.at(a.ports.rtp), self.at(b.ports.rtp));
        let keys = GrantedKeys { caller: keys(a.keys), callee: keys(b.keys) };
        Ok(AnchorGrant { keys, ..granted })
    }

    async fn renew(&self, renew: &Renew) -> Result<Vec<RelayKey>, AnchorRefused> {
        let suites = self.suites(&renew.security)?;
        let (session, side) = (session_id::of(&renew.session), commands::relay_side(renew.side));
        let renewed = self.relay.renew(session, side, &suites).await;
        renewed.map(keys).map_err(|e| AnchorRefused(e.to_string()))
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        commands::perform(&self.relay, command, &self.counters).await
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(self.relay.names().await.map_err(closed)?.held)
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        let names = self.relay.names().await.map_err(closed)?;
        Ok(Probe { held: names.held, granted: names.granted, released: names.released })
    }

    fn learns_sources(&self) -> bool {
        true
    }

    fn secures_media(&self) -> bool {
        self.secures
    }
}
