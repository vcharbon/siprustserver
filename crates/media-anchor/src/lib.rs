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
//! side, the IP of its interface and the side's RTP port. A failed side B releases side A
//! first.
//!
//! A side is opened as it is asked or refused: secured where the port serves that
//! ([`RelayAnchor::securing`]), on the interface of the relay it names, or the
//! relay's first. A secured side is granted the keys the relay drew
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
//!
//! A process that runs the relay it serves calls with holds it as a
//! [`SupervisedRelay`]. On a port of one, a command while none runs is answered not
//! held, the session being over for good; an opening is refused.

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
mod figures;
mod forward;
mod reported;
mod sampled;
mod session_id;
mod supervised;

pub use figures::Figures;
pub use forward::NoticeForwarder;
pub use sampled::Sampled;
pub use supervised::{Started, SupervisedRelay};

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, GrantedKeys, Open, OpenSide,
    Probe, RelayKey, Renew, SideSecurity, Unreachable,
};
use commands::Counters;
use media_relay::{AllocateFailure, GrantedKey, RelayClosed, RelayHandle, SideGrant};
use media_relay_core::{SessionId, SessionReport, Side};
use sip_clock::Clock;
use srtp::Suite;
use supervised::Running;
use tokio::sync::watch;

/// A relay driven as a media port, its sides in the clear unless it is made to
/// secure them: what it does not serve it refuses.
/// Clones share the relay and the counters.
#[derive(Debug, Clone)]
pub struct RelayAnchor {
    relay: Running,
    pair: Arc<str>,
    secures: bool,
    every_interface: bool,
    /// Whether a relay that ends is followed by one that holds none of its sessions.
    supervised: bool,
    counters: Arc<Counters>,
    clock: Option<Clock>,
}

impl RelayAnchor {
    /// A port on `relay`, the relay pair named `pair`. Every port on one relay
    /// is given its one pair name.
    pub fn new(relay: RelayHandle, pair: impl Into<Arc<str>>) -> Self {
        Self::on(watch::channel(Some(relay)).1, pair)
    }

    fn on(relay: Running, pair: impl Into<Arc<str>>) -> Self {
        let counters = Arc::default();
        let (pair, secures, every_interface) = (pair.into(), false, false);
        Self { relay, pair, secures, every_interface, supervised: false, counters, clock: None }
    }

    /// This port, granting secured sides too
    /// ([`secures_media`](AnchorPort::secures_media)).
    pub fn securing(self) -> Self {
        Self { secures: true, ..self }
    }

    /// This port, a side of any interface being on the relay's first: a simulated
    /// relay's, whose host tells no interface from another.
    pub fn serving_every_interface(self) -> Self {
        Self { every_interface: true, ..self }
    }

    /// This port, the instants of a release's report on `clock`, its worker's; without
    /// one they are left out.
    pub fn on_clock(self, clock: Clock) -> Self {
        Self { clock: Some(clock), ..self }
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

    /// The B2BUA's report of `report`, which `relay` gave, as a release on this port
    /// answers it.
    pub fn reported(
        &self,
        relay: &RelayHandle,
        report: &SessionReport,
    ) -> b2bua::anchor::SessionReport {
        reported::reported(report, reported::Epoch::of(self.clock.as_ref(), relay))
    }

    /// The relay that runs now.
    fn running(&self) -> Result<RelayHandle, RelayClosed> {
        self.relay.borrow().clone().ok_or(RelayClosed)
    }

    /// The relay's id of the session named `name`.
    pub fn relay_session(name: &str) -> SessionId {
        session_id::of(name)
    }

    /// The relay's interface a side is opened on; `None`: its first.
    fn interface<'s>(&self, side: &'s OpenSide) -> Option<&'s str> {
        side.interface.as_deref().filter(|_| !self.every_interface)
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

/// Where the relay receives the party of a side granted `grant`.
fn at(grant: &SideGrant) -> SocketAddr {
    SocketAddr::new(grant.ip, grant.ports.rtp)
}

/// What `granted` is to the B2BUA.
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
        let suites = self.suites(&open.caller.security)?;
        let callee_suites = self.suites(&open.callee.security)?;
        let relay = self.running().map_err(|closed| AnchorRefused(closed.to_string()))?;
        let on = self.interface(&open.caller);
        let a = relay.open_on(on, session, name, Side::A, &suites).await;
        let a = a.map_err(|e| AnchorRefused(e.to_string()))?;
        let on = self.interface(&open.callee);
        let b = match relay.open_on(on, session, name, Side::B, &callee_suites).await {
            Ok(b) => b,
            Err(held @ (AllocateFailure::HeldOtherwise | AllocateFailure::OtherName)) => {
                return Err(AnchorRefused(held.to_string()));
            }
            Err(e) => {
                let _ = relay.release(session).await;
                return Err(AnchorRefused(e.to_string()));
            }
        };
        let granted = AnchorGrant::plain(at(&a), at(&b));
        let keys = GrantedKeys { caller: keys(a.keys), callee: keys(b.keys) };
        Ok(AnchorGrant { keys, ..granted })
    }

    async fn renew(&self, renew: &Renew) -> Result<Vec<RelayKey>, AnchorRefused> {
        let suites = self.suites(&renew.security)?;
        let (session, side) = (session_id::of(&renew.session), commands::relay_side(renew.side));
        let relay = self.running().map_err(|closed| AnchorRefused(closed.to_string()))?;
        let renewed = relay.renew(session, side, &suites).await;
        renewed.map(keys).map_err(|e| AnchorRefused(e.to_string()))
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        let running = self.running().ok();
        let answer =
            commands::perform(running.as_ref(), command, &self.counters, self.clock.as_ref()).await;
        answer.or_else(|closed| if self.supervised { Ok(Answer::NotHeld) } else { Err(closed) })
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(self.running().map_err(closed)?.names().await.map_err(closed)?.held)
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        let names = self.running().map_err(closed)?.names().await.map_err(closed)?;
        Ok(Probe { held: names.held, granted: names.granted, released: names.released })
    }

    fn learns_sources(&self) -> bool {
        true
    }

    fn secures_media(&self) -> bool {
        self.secures
    }
}
