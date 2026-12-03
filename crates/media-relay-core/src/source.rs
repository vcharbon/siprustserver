//! Which source a side's port hears. A side whose source is stated hears
//! its stated far address of the port's component, and no other (strict
//! source). A learned side takes the first source that sends to the port
//! after the statement, and for [`LEARNING_WINDOW`] from that datagram a
//! source at the stated address of the component takes its place; then it
//! hears the source it holds and no other. RTP and RTCP are learned apart.
//! A statement of a side that keeps its RTP address, its RTCP address and
//! its source keeps every source the side took; one that changes any of
//! the three forgets them.

use std::net::SocketAddr;
use std::time::Duration;

use crate::answers::DropReason;
use crate::ids::Component;
use crate::session::{FarAddress, SideState, Source, Taken};

/// How long after a learned side takes a source a source at the stated
/// address still takes its place: provisional, the reference relay's
/// window.
pub const LEARNING_WINDOW: Duration = Duration::from_secs(3);

impl SideState {
    /// Whether the side's `component` port takes a datagram from `src`,
    /// arrived at `now`, by the module's rule; a learned side takes `src`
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
        let taken = self.taken_mut(component);
        match *taken {
            None => {
                *taken =
                    Some(Taken { source: src, window_ends: now.saturating_add(LEARNING_WINDOW) });
                Ok(())
            }
            Some(held) if held.source == src => Ok(()),
            Some(held) if expected == Some(src) && now < held.window_ends => {
                *taken = Some(Taken { source: src, ..held });
                Ok(())
            }
            Some(_) => Err(DropReason::StrictSource),
        }
    }

    /// Where the side's far party receives `component`: the source it took
    /// there, else the stated address.
    pub(crate) fn far_of(&self, component: Component) -> Option<SocketAddr> {
        let taken = match component {
            Component::Rtp => self.taken_rtp,
            Component::Rtcp => self.taken_rtcp,
        };
        taken.map(|t| t.source).or_else(|| self.stated.and_then(|far| far.of(component)))
    }

    /// The side stated `far`: the sources it took are kept when `far`
    /// keeps the RTP address, the RTCP address and the source of the far
    /// address stated before, and forgotten otherwise.
    pub(crate) fn state_far(&mut self, far: FarAddress) {
        let hearing = |far: FarAddress| (far.rtp, far.rtcp, far.source);
        let keeps_sources = self.stated.is_some_and(|stated| hearing(stated) == hearing(far));
        self.stated = Some(far);
        if !keeps_sources {
            self.taken_rtp = None;
            self.taken_rtcp = None;
        }
    }

    fn taken_mut(&mut self, component: Component) -> &mut Option<Taken> {
        match component {
            Component::Rtp => &mut self.taken_rtp,
            Component::Rtcp => &mut self.taken_rtcp,
        }
    }
}
