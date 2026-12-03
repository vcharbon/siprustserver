//! Which source a side's port hears; RTP and RTCP each apart.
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
//! after it finds it ended.

use std::net::SocketAddr;
use std::time::Duration;

use crate::answers::DropReason;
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
    ) -> Result<(), DropReason> {
        let stated = self.stated.ok_or(DropReason::NotStated)?;
        let expected = stated.of(component);
        if stated.source == Source::Stated {
            return if expected == Some(src) { Ok(()) } else { Err(DropReason::StrictSource) };
        }
        let learning = self.learning_at(now);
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
        if !keeps_sources {
            self.held_rtp = None;
            self.held_rtcp = None;
            self.window_ends = Some(now.saturating_add(LEARNING_WINDOW));
        }
    }

    /// Whether the side's window is open at `now`; a `now` at or past its
    /// end ends it.
    fn learning_at(&mut self, now: Duration) -> bool {
        let open = self.window_ends.is_some_and(|end| now < end);
        if !open {
            self.window_ends = None;
        }
        open
    }

    fn held_mut(&mut self, component: Component) -> &mut Option<Held> {
        match component {
            Component::Rtp => &mut self.held_rtp,
            Component::Rtcp => &mut self.held_rtcp,
        }
    }
}
