//! The room of one port: the datagrams that wait at it, unread, bounded in
//! number and in bytes. What arrives past either bound is dropped there,
//! counted, and costs no other port.

use std::collections::VecDeque;
use std::sync::Arc;

use sip_net::{PreIngressAction, PreIngressHook};
use tokio::sync::Mutex;

/// The datagrams a port's room holds.
pub(crate) const DATAGRAMS_MAX: usize = 1024;
/// The bytes of them: provisional. A full count of 20 ms PCMU packets fits.
const BYTES_MAX: usize = 256 * 1024;

/// The lengths of the datagrams that wait, oldest first, and their sum.
#[derive(Debug, Default)]
struct Waiting {
    lengths: VecDeque<usize>,
    bytes: usize,
}

impl Waiting {
    /// Whether a datagram of `len` bytes has room, in bytes, behind the
    /// `depth` that wait: those before them were read since. One past the
    /// count is let through, for the queue to refuse.
    fn has_room(&mut self, len: usize, depth: usize) -> bool {
        let read = self.lengths.len().saturating_sub(depth);
        let read: usize = self.lengths.drain(..read).sum();
        self.bytes = self.bytes.saturating_sub(read);
        let bytes = self.bytes.saturating_add(len);
        if bytes > BYTES_MAX {
            return false;
        }
        if depth < DATAGRAMS_MAX {
            self.lengths.push_back(len);
            self.bytes = bytes;
        }
        true
    }
}

/// The bound in bytes of one port, which its bind's receive pump asks at
/// each datagram and no other task does: a pump that found it taken would
/// queue its datagram under the bound in number alone.
pub(crate) fn bounded_in_bytes() -> PreIngressHook {
    let waiting = Mutex::new(Waiting::default());
    Arc::new(move |arrival, _, load| {
        let len = arrival.raw().len();
        let has_room = waiting.try_lock().map_or(true, |mut w| w.has_room(len, load.depth));
        if has_room {
            PreIngressAction::Accept
        } else {
            PreIngressAction::Drop
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datagram_read_leaves_its_bytes_to_the_next() {
        let mut waiting = Waiting::default();
        assert!(waiting.has_room(BYTES_MAX - 100, 0));
        assert!(waiting.has_room(100, 1));
        assert!(!waiting.has_room(1, 2), "full");
        assert!(!waiting.has_room(BYTES_MAX, 1), "a hundred bytes wait");
        assert!(waiting.has_room(BYTES_MAX - 100, 1));
        assert!(!waiting.has_room(1, 2), "full again");
        assert!(waiting.has_room(BYTES_MAX, 0), "nothing waits");
    }

    #[test]
    fn a_datagram_past_the_count_has_no_room() {
        let mut waiting = Waiting::default();
        for depth in 0..DATAGRAMS_MAX {
            assert!(waiting.has_room(1, depth));
        }
        assert!(!waiting.has_room(1, DATAGRAMS_MAX));
        assert!(waiting.has_room(1, DATAGRAMS_MAX - 1), "one was read");
    }
}
