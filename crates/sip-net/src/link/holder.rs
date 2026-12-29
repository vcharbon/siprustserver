//! Which front proxy holds an outside address, as far as a worker heard. Several may listen
//! there, and the network leads it to one of them, which no proxy knows of itself: the one
//! at which a connection opened there last (ADR-0090 §6).

use std::net::IpAddr;
use std::sync::Mutex;

use crate::poison;

#[derive(Debug, Clone, Copy)]
struct Heard {
    /// Where its links leave from.
    proxy: IpAddr,
    /// On the worker's clock, and before its start where a proxy knew it earlier.
    at_ms: i64,
}

/// The holder of one outside address.
#[derive(Debug, Default)]
pub(super) struct Holder(Mutex<Option<Heard>>);

impl Holder {
    /// The network led the address to `proxy` at `at_ms`: it holds it unless another proved
    /// so since.
    pub fn was(&self, proxy: IpAddr, at_ms: i64) {
        let mut heard = poison::link(&self.0);
        if heard.is_none_or(|last| at_ms >= last.at_ms) {
            *heard = Some(Heard { proxy, at_ms });
        }
    }

    pub fn proxy(&self) -> Option<IpAddr> {
        poison::link(&self.0).map(|heard| heard.proxy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_a_connection_opened_at_holds_it_however_late_that_is_said() {
        let [first, second] = [1, 2].map(|last| IpAddr::from([192, 0, 2, last]));
        let holder = Holder::default();
        assert_eq!(holder.proxy(), None);
        holder.was(second, -500);
        holder.was(first, -900);
        assert_eq!(holder.proxy(), Some(second), "both before this worker started");
        for (proxy, at_ms, holds) in [
            (first, 1_000, first),
            (second, 2_000, second),
            (first, 1_900, second),
            (second, 1_500, second),
            (first, 1_999, second),
            (first, 2_100, first),
        ] {
            holder.was(proxy, at_ms);
            assert_eq!(holder.proxy(), Some(holds), "{proxy} at {at_ms}");
        }
    }
}
