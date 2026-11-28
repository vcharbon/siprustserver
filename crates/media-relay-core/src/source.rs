//! Which source a side's port hears: the side's stated far address of the
//! port's component, and no other (strict source).

use std::net::SocketAddr;

use crate::answers::DropReason;
use crate::ids::Component;
use crate::session::SideState;

impl SideState {
    /// Whether the side's `component` port takes a datagram from `src`: only
    /// when `src` is exactly the side's stated address of that component.
    /// Before a far address is stated the side hears no one; a side whose
    /// stated address has no RTCP address hears no RTCP.
    pub(crate) fn admit(&self, component: Component, src: SocketAddr) -> Result<(), DropReason> {
        let stated = self.stated.ok_or(DropReason::NotStated)?;
        match stated.of(component) {
            Some(expected) if expected == src => Ok(()),
            _ => Err(DropReason::StrictSource),
        }
    }
}
