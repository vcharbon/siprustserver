//! What of a source's RTP must leave toward a secured side under one key, as
//! the numbers and instants of its packets tell it.
//!
//! A packet is heard but for one of these causes: its number was heard before;
//! it is from before the first number of its numbering, at the first packet or
//! at a restart; or its number is 3,000 or more ahead of the others or 100 or
//! more behind them (RFC 3550 appendix A.1), and it does not follow the number
//! that came just before it, or the others were heard less than 100 ms before.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

/// One source's numbers since they started, counted on past each wrap.
struct Numbers {
    first: u64,
    highest: u64,
    heard: HashSet<u64>,
    last: Duration,
    /// The far number that came just before.
    far: Option<u16>,
}

impl Numbers {
    fn starting(seq: u16, at: Duration) -> Self {
        let first = (1 << 16) + u64::from(seq);
        Self { first, highest: first, heard: [first].into(), last: at, far: None }
    }

    /// Whether the packet `seq`, arrived at `at`, must leave.
    fn must_leave(&mut self, seq: u16, at: Duration) -> bool {
        let ahead = u64::from(seq.wrapping_sub(self.highest as u16));
        let behind = u64::from((self.highest as u16).wrapping_sub(seq));
        if ahead >= 3_000 && behind >= 100 {
            let follows = self.far.replace(seq) == Some(seq.wrapping_sub(1));
            if !follows || at - self.last < Duration::from_millis(100) {
                return false;
            }
            *self = Self::starting(seq, at);
            return true;
        }
        (self.far, self.last) = (None, self.last.max(at));
        let number = if ahead < 3_000 { self.highest + ahead } else { self.highest - behind };
        self.highest = self.highest.max(number);
        self.heard.insert(number) && number >= self.first
    }
}

/// The sources toward one side since it was last secured.
#[derive(Default)]
pub struct Model(BTreeMap<u32, Numbers>);

impl Model {
    /// Whether the RTP `packet`, arrived at `at`, must leave.
    pub fn must_leave(&mut self, packet: &[u8], at: Duration) -> bool {
        let seq = u16::from_be_bytes([packet[2], packet[3]]);
        let ssrc = u32::from_be_bytes(packet[8..12].try_into().unwrap());
        match self.0.get_mut(&ssrc) {
            Some(numbers) => numbers.must_leave(seq, at),
            None => {
                self.0.insert(ssrc, Numbers::starting(seq, at));
                true
            }
        }
    }
}
