//! The property's own table of a forked callee's early dialogs, kept from
//! what the test sent, never read from the core: what the relay's callee
//! side must hold after each message (I1, I2).
//!
//! - I1: the callee side holds the attached dialog's address, the answering
//!   dialog's own, or it is closed; never an ended dialog's, never another
//!   fork's at or after the 2xx; every closing is counted.
//! - I2: attached is, among the live tracked dialogs that stated a
//!   description, a claiming one first, then the highest rank. The rank
//!   rises on a first description and on a new claim alone. A full table
//!   drops an undescribed dialog, else the oldest not attached, for a
//!   described newcomer; an undescribed newcomer to a full table is the one
//!   untracked.

use std::net::SocketAddr;

use b2bua::anchor::{Direction, EARLY_DIALOGS_TRACKED};

/// What the relay's callee side holds: a party's address and direction, or
/// closed (nothing forwarded either way).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    At(SocketAddr, Direction),
    Closed,
}

/// One early dialog as the test made it.
#[derive(Clone, Debug)]
pub struct Dialog {
    pub tag: String,
    pub at: SocketAddr,
    pub described: bool,
    pub early_media: Option<Direction>,
    pub rank: u64,
    pub tracked: bool,
    pub live: bool,
}

/// The test's table, and what it expects the relay to hold.
#[derive(Debug, Default)]
pub struct Model {
    pub dialogs: Vec<Dialog>,
    clock: u64,
    pub held: Option<Held>,
    pub untracked: u64,
    pub closed_at_answer: u64,
    /// The statements of a closed callee side the relay is owed so far.
    pub closings: u64,
    pub answered: bool,
    /// The statements of the callee side the relay is owed so far: one per
    /// change of what it holds.
    pub changes: usize,
}

/// Whether `early_media` claims early media toward the caller (RFC 5009).
pub fn claims(early_media: Option<Direction>) -> bool {
    matches!(early_media, Some(Direction::SendRecv | Direction::SendOnly))
}

/// The callee side's direction under `early_media`, from the callee's view.
pub fn narrowed(early_media: Option<Direction>) -> Direction {
    early_media.unwrap_or(Direction::SendRecv)
}

impl Model {
    fn index(&self, tag: &str) -> Option<usize> {
        self.dialogs.iter().position(|d| d.tag == tag)
    }

    /// The dialog `tag`, if the test made it.
    pub fn dialog(&self, tag: &str) -> Option<&Dialog> {
        self.index(tag).and_then(|i| self.dialogs.get(i))
    }

    fn tracked(&self) -> usize {
        self.dialogs.iter().filter(|d| d.tracked && d.live).count()
    }

    /// The attached dialog (I2).
    pub fn attached(&self) -> Option<&Dialog> {
        self.dialogs
            .iter()
            .filter(|d| d.tracked && d.live && d.described)
            .max_by_key(|d| (claims(d.early_media), d.rank))
    }

    /// Dialog `tag` at `at` states, on one message: a description when
    /// `described`, and `early_media` where the message carries the header.
    pub fn states(
        &mut self,
        tag: &str,
        at: SocketAddr,
        described: bool,
        early_media: Option<Direction>,
    ) {
        if self.answered {
            return;
        }
        let known = self.index(tag).filter(|&i| self.dialogs.get(i).is_some_and(|d| d.tracked));
        let at_index = match known {
            Some(i) => i,
            None => {
                if self.tracked() >= EARLY_DIALOGS_TRACKED && !self.make_room(described) {
                    self.untracked += 1;
                    return;
                }
                let fresh = Dialog {
                    tag: tag.to_string(),
                    at,
                    described: false,
                    early_media: None,
                    rank: 0,
                    tracked: true,
                    live: true,
                };
                match self.index(tag) {
                    Some(i) => {
                        if let Some(slot) = self.dialogs.get_mut(i) {
                            *slot = fresh;
                        }
                        i
                    }
                    None => {
                        self.dialogs.push(fresh);
                        self.dialogs.len() - 1
                    }
                }
            }
        };
        self.clock += 1;
        let clock = self.clock;
        if let Some(d) = self.dialogs.get_mut(at_index) {
            let first_description = described && !d.described;
            let new_claim = early_media.is_some() && claims(early_media) && !claims(d.early_media);
            d.described |= described;
            if early_media.is_some() {
                d.early_media = early_media;
            }
            if first_description || new_claim {
                d.rank = clock;
            }
        }
        self.settle();
    }

    /// Dialog `tag` states `early_media` inside its early dialog (an UPDATE,
    /// the 200 to a PRACK or an UPDATE): a dialog the table tracks alone
    /// takes it, since only a provisional brings a dialog to the table.
    pub fn states_inside(&mut self, tag: &str, at: SocketAddr, early_media: Direction) {
        if self.dialog(tag).is_some_and(|d| d.tracked && d.live) {
            self.states(tag, at, false, Some(early_media));
        }
    }

    /// Room for a newcomer that states a description when `described`: the
    /// first seen undescribed dialog, else, for a described newcomer alone,
    /// the described one of lowest rank, never the attached one. Whether
    /// one was dropped.
    fn make_room(&mut self, described: bool) -> bool {
        let attached = self.attached().map(|d| d.tag.clone());
        let victim = self
            .dialogs
            .iter()
            .enumerate()
            .filter(|(_, d)| d.tracked && d.live && Some(&d.tag) != attached.as_ref())
            .filter(|(_, d)| described || !d.described)
            .min_by_key(|(i, d)| (d.described, if d.described { d.rank } else { *i as u64 }))
            .map(|(i, _)| i);
        let Some(i) = victim else { return false };
        if let Some(d) = self.dialogs.get_mut(i) {
            d.tracked = false;
        }
        self.untracked += 1;
        true
    }

    /// Dialog `tag` ended (a 199).
    pub fn ends(&mut self, tag: &str) {
        if let Some(d) = self.index(tag).and_then(|i| self.dialogs.get_mut(i)) {
            d.live = false;
        }
        self.settle();
    }

    /// What the callee side holds before the answer: the attached dialog's
    /// address under its early media, else closed once anything was held.
    fn settle(&mut self) {
        let next = match self.attached() {
            Some(d) => Some(Held::At(d.at, narrowed(d.early_media))),
            None => self.held.map(|_| Held::Closed),
        };
        self.hold(next);
    }

    fn hold(&mut self, next: Option<Held>) {
        if next != self.held {
            self.changes += 1;
            if next == Some(Held::Closed) {
                self.closings += 1;
            }
        }
        self.held = next;
    }

    /// Dialog `tag` at `at` answers 2xx: with a description in `direction`
    /// when `described`, else its own last answer, held where the table
    /// still tracks its description, else closed and counted.
    pub fn answers(&mut self, tag: &str, at: SocketAddr, described: Option<Direction>) {
        let own = self.dialog(tag).filter(|d| d.tracked && d.described).map(|d| d.at);
        self.answered = true;
        let next = match (described, own) {
            (Some(direction), _) => Held::At(at, direction),
            (None, Some(own)) => Held::At(own, Direction::SendRecv),
            (None, None) => {
                self.closed_at_answer += 1;
                Held::Closed
            }
        };
        self.hold(Some(next));
    }
}
