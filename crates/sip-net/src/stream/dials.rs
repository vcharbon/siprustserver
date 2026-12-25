//! The connections this side opens: how many it may have, in all and to one address.
//! Who sends requests states where they are answered, so a stranger chooses where some
//! are opened.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use super::door::{enter, is_past, leave, Site};
use crate::poison;

/// How many connections this side has open, those being opened included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialLimits {
    pub max: usize,
    /// The most to one IP address (of an IPv6 one, its /64).
    pub max_per_address: usize,
    /// The most opened to answer a request whose own connection closed, on a listener
    /// that secures nothing: the rest is kept for what this side asks.
    pub max_to_answer: usize,
}

impl DialLimits {
    pub const DEFAULT: Self = Self { max: 1_024, max_per_address: 32, max_to_answer: 256 };

    /// The first limit that opens nothing.
    pub(super) fn closed_by(&self) -> Option<&'static str> {
        let none = [
            ("dials.max", self.max == 0),
            ("dials.max_per_address", self.max_per_address == 0),
            ("dials.max_to_answer", self.max_to_answer == 0),
        ];
        none.into_iter().find(|(_, is_none)| *is_none).map(|(name, _)| name)
    }
}

impl Default for DialLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a connection is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DialledTo {
    /// Send a request, or be there for a peer.
    Ask,
    /// Answer where a request said, its connection being closed.
    Answer,
}

#[derive(Debug, Default)]
struct Open {
    all: usize,
    to_answer: usize,
    to_addresses: HashMap<Site, usize>,
}

/// The connections one listener opened.
#[derive(Debug)]
pub(super) struct Dials {
    limits: DialLimits,
    open: Mutex<Open>,
}

impl Dials {
    pub fn new(limits: DialLimits) -> Arc<Self> {
        Arc::new(Self { limits, open: Mutex::default() })
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        poison::dials(&self.open)
    }

    /// The place of a connection to `address`, when there is one.
    pub fn place(self: &Arc<Self>, address: IpAddr, to: DialledTo) -> Option<Dialled> {
        let site = Site::of(address);
        let mut open = self.open();
        let answers = to == DialledTo::Answer;
        let is_full = open.all >= self.limits.max
            || is_past(&open.to_addresses, &site, self.limits.max_per_address)
            || (answers && open.to_answer >= self.limits.max_to_answer);
        if is_full {
            return None;
        }
        open.all = open.all.saturating_add(1);
        open.to_answer = open.to_answer.saturating_add(usize::from(answers));
        enter(&mut open.to_addresses, site);
        drop(open);
        Some(Dialled { dials: self.clone(), site, answers })
    }
}

/// A connection this side opened, until it is dropped.
#[derive(Debug)]
pub(super) struct Dialled {
    dials: Arc<Dials>,
    site: Site,
    answers: bool,
}

impl Drop for Dialled {
    fn drop(&mut self) {
        let mut open = self.dials.open();
        open.all = open.all.saturating_sub(1);
        open.to_answer = open.to_answer.saturating_sub(usize::from(self.answers));
        leave(&mut open.to_addresses, &self.site);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(last: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, last])
    }

    #[test]
    fn answers_leave_places_for_requests_and_no_address_has_them_all() {
        let limits = DialLimits { max: 6, max_per_address: 3, max_to_answer: 4 };
        let dials = Dials::new(limits);
        let to = |last, why| dials.place(at(last), why);
        let mut held: Vec<_> = (0..3).filter_map(|_| to(1, DialledTo::Answer)).collect();
        assert_eq!(held.len(), 3);
        assert!(to(1, DialledTo::Ask).is_none(), "one address");
        held.extend(to(2, DialledTo::Answer));
        assert!(to(3, DialledTo::Answer).is_none(), "answers");
        held.extend([to(3, DialledTo::Ask), to(3, DialledTo::Ask)].into_iter().flatten());
        assert_eq!(held.len(), 6);
        assert!(to(4, DialledTo::Ask).is_none(), "all");
        held.clear();
        assert!(to(1, DialledTo::Answer).is_some());
        assert!(dials.open().to_addresses.is_empty() && dials.open().all == 0);
    }
}
