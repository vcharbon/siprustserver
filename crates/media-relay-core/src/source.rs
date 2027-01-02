//! Which source a side's port hears; RTP and RTCP each apart. A source the
//! relay could not send to (`usable`) is never heard.
//!
//! A side whose source is stated hears its stated address of the component
//! and no other (strict source).
//!
//! A side whose source is learned holds at most one source of each
//! component, and the other side's datagrams of that component go to it;
//! until it holds one they go to its stated address. A statement that
//! changes the side's RTP address, its RTCP address or its source, the
//! side's first included, forgets the sources held and opens the side's
//! **window**: [`LEARNING_WINDOW`] from the statement's instant, its end
//! excluded. A statement that keeps the three keeps the sources held and
//! the window as they are.
//!
//! A source **ranks** against the side's stated address of the component:
//! 3 the same address and port, 2 the same IP on another port, 1 another IP
//! on the same port, 0 neither or no address stated. Inside the window a
//! source is admitted exactly when its rank is at least the best rank
//! admitted in the window so far, and the side holds the source admitted
//! last. At the window's end the source held is final: it alone is
//! admitted. When none was admitted inside the window, the first source to
//! send after it is held and final at once. A datagram the directions
//! withhold counts as its source sending. The window ends at the first
//! datagram at or past its end, so a datagram of an older instant given
//! after it finds it ended. A datagram of an instant older than the
//! statement that opened the window is refused: it holds nothing and ends
//! nothing.
//!
//! A secured side whose source is learned has no window: it follows, at any
//! time, the source of each datagram that authenticates under its party's
//! current key with an index above every other of its SSRC. Speech and reports
//! have indices of their own: where they share a port, a report overtaken by
//! speech from a new address moves the side back until the next datagram.

use std::net::SocketAddr;
use std::time::Duration;

use crate::answers::DropReason;
use crate::config::RelayConfig;
use crate::ids::Component;
use crate::session::{FarAddress, SideState, Source};

/// The length of a learned side's window: provisional, the reference
/// relay's.
pub const LEARNING_WINDOW: Duration = Duration::from_secs(3);

/// How near a source is to the stated address of its component, the
/// lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Rank {
    Neither,
    SamePort,
    SameIp,
    SameAddress,
}

impl Rank {
    fn of(src: SocketAddr, stated: Option<SocketAddr>) -> Self {
        let Some(stated) = stated else {
            return Self::Neither;
        };
        match (src.ip() == stated.ip(), src.port() == stated.port()) {
            (true, true) => Self::SameAddress,
            (true, false) => Self::SameIp,
            (false, true) => Self::SamePort,
            (false, false) => Self::Neither,
        }
    }
}

/// A learned side's window: the instant of the statement that opened it,
/// and whether a datagram at or past its end has ended it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Window {
    opened: Duration,
    ended: bool,
}

impl Window {
    fn opening_at(now: Duration) -> Self {
        Self { opened: now, ended: false }
    }

    /// Whether `now` is older than the statement that opened the window.
    fn predates(self, now: Duration) -> bool {
        now < self.opened
    }

    /// Whether the window is open at `now`; a `now` at or past its end ends
    /// it.
    fn open_at(&mut self, now: Duration) -> bool {
        self.ended |= now >= self.opened.saturating_add(LEARNING_WINDOW);
        !self.ended
    }
}

/// The source a learned side holds on a component, and its rank: the best
/// rank admitted in the window, the source admitted last having it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Held {
    pub(crate) source: SocketAddr,
    rank: Rank,
}

impl SideState {
    /// Whether the side's `component` port takes a datagram from `src`,
    /// arrived at `now`, by the module's rule; a learned side holds `src`
    /// as it admits it. Before a far address is stated the side hears no
    /// one; a stated side whose stated address has no RTCP address hears no
    /// RTCP.
    pub(crate) fn admit(
        &mut self,
        component: Component,
        src: SocketAddr,
        now: Duration,
        config: &RelayConfig,
    ) -> Result<(), DropReason> {
        let stated = self.stated.ok_or(DropReason::NotStated)?;
        if config.usable(src).is_err() {
            return Err(DropReason::StrictSource);
        }
        let expected = stated.of(component);
        if stated.source == Source::Stated {
            return if expected == Some(src) { Ok(()) } else { Err(DropReason::StrictSource) };
        }
        if self.window.predates(now) {
            return Err(DropReason::StrictSource);
        }
        let learning = self.window.open_at(now);
        let rank = Rank::of(src, expected);
        let held = self.held_mut(component);
        let admitted = match *held {
            None => true,
            Some(held) if learning => rank >= held.rank,
            Some(held) => held.source == src,
        };
        if !admitted {
            return Err(DropReason::StrictSource);
        }
        *held = Some(Held { source: src, rank });
        Ok(())
    }

    /// Whether a secured side's `component` port looks at a datagram from
    /// `src`: on a stated side only from the stated address, on a learned one
    /// from any the relay may send to.
    pub(crate) fn looks_at(
        &self,
        component: Component,
        src: SocketAddr,
        config: &RelayConfig,
    ) -> Result<(), DropReason> {
        let stated = self.stated.ok_or(DropReason::NotStated)?;
        let heard = stated.source == Source::Learned || stated.of(component) == Some(src);
        if heard && config.usable(src).is_ok() {
            Ok(())
        } else {
            Err(DropReason::StrictSource)
        }
    }

    /// `src` sent the newest authentic packet of its source on `component`: a
    /// learned side holds it, whenever it comes.
    pub(crate) fn follow(&mut self, component: Component, src: SocketAddr) {
        if self.stated.is_some_and(|stated| stated.source == Source::Learned) {
            *self.held_mut(component) = Some(Held { source: src, rank: Rank::SameAddress });
        }
    }

    /// Where the side's far party receives `component`: the source it holds
    /// there, else the stated address.
    pub(crate) fn far_of(&self, component: Component) -> Option<SocketAddr> {
        let held = match component {
            Component::Rtp => self.held_rtp,
            Component::Rtcp => self.held_rtcp,
        };
        held.map(|h| h.source).or_else(|| self.stated.and_then(|far| far.of(component)))
    }

    /// The side stated `far` at `now`: the sources it holds and its window
    /// are kept when `far` keeps the RTP address, the RTCP address and the
    /// source of the far address stated before; otherwise the sources are
    /// forgotten and the window opens at `now`.
    pub(crate) fn state_far(&mut self, far: FarAddress, now: Duration) {
        let hearing = |far: FarAddress| (far.rtp, far.rtcp, far.source);
        let keeps_sources = self.stated.is_some_and(|stated| hearing(stated) == hearing(far));
        self.stated = Some(far);
        self.statistics.restated();
        if !keeps_sources {
            self.held_rtp = None;
            self.held_rtcp = None;
            self.window = Window::opening_at(now);
        }
    }

    fn held_mut(&mut self, component: Component) -> &mut Option<Held> {
        match component {
            Component::Rtp => &mut self.held_rtp,
            Component::Rtcp => &mut self.held_rtcp,
        }
    }
}
