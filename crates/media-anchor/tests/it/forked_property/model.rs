//! The property's own table of a forked callee's early dialogs, kept from
//! what the test sent, never read from the core: what the relay's two sides
//! must hold after each message, from the INVITE to the call's end (I1, I2,
//! and the rulings on a failed attempt).
//!
//! - I1: the callee side holds a live attached dialog's address, the
//!   answering dialog's own, or it is closed from the moment the call goes
//!   on without that dialog: at once when it ends while others of its
//!   attempt ring, at the next dial when its attempt fails; never another
//!   fork's at or after the 2xx; every closing is counted.
//! - I2: attached is, among the live tracked dialogs that stated a
//!   description, a claiming one first, then the highest rank. The rank
//!   rises on a description that differs from the dialog's last (its first
//!   included) and on a new claim alone. A full table drops an undescribed
//!   dialog, else the oldest not attached, for a described newcomer; an
//!   undescribed newcomer to a full table is the one untracked.
//! - The caller side holds the caller's address from her INVITE on, in her
//!   own direction, which before the answer the attached dialog's
//!   `P-Early-Media` alone narrows, mirrored to her view (RFC 5009).
//! - While an attempt has failed (its consult pending, or the failure
//!   relayed), neither side is told anything; the call's next dial states
//!   both again as the new attempt stands.

use std::net::SocketAddr;

use b2bua::anchor::Direction;

/// The most early dialogs of a leg the table tracks, as the docs state the
/// cap.
pub const TRACKED: usize = 8;

/// What a relay side holds: a party's address and direction, or closed
/// (nothing forwarded either way).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    At(SocketAddr, Direction),
    Closed,
}

/// What the relay is owed for one side: what it holds, and how many
/// statements of it so far, one per change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Side {
    pub held: Option<Held>,
    pub changes: usize,
}

impl Side {
    /// The side holds `next`: whether that is a change.
    fn hold(&mut self, next: Option<Held>) -> bool {
        let changed = next != self.held;
        if changed {
            self.changes += 1;
        }
        self.held = next;
        changed
    }
}

/// One early dialog as the test made it.
#[derive(Clone, Debug)]
pub struct Dialog {
    pub tag: String,
    /// The address its last description stated.
    pub at: SocketAddr,
    pub described: bool,
    pub early_media: Option<Direction>,
    pub rank: u64,
    pub tracked: bool,
    pub live: bool,
    /// The table dropped the dialog for room earlier in the call and took it
    /// again: a new dialog, which states no `P-Early-Media` of its earlier
    /// self.
    pub returned: bool,
}

/// The test's table, and what it expects the relay to hold.
#[derive(Debug)]
pub struct Model {
    pub dialogs: Vec<Dialog>,
    clock: u64,
    alice: SocketAddr,
    pub callee: Side,
    pub caller: Side,
    pub untracked: u64,
    pub closed_at_answer: u64,
    /// The statements of a closed callee side the relay is owed so far.
    pub closings: u64,
    pub answered: bool,
    /// The call was routed again after an attempt whose dialog attached at
    /// its failure held a `P-Early-Media` that narrowed the caller's
    /// direction; the caller is sent no 199 (RFC 6228) for it.
    pub rerouted_past_narrowing: bool,
}

/// Whether `early_media` claims early media toward the caller (RFC 5009).
pub fn claims(early_media: Option<Direction>) -> bool {
    matches!(early_media, Some(Direction::SendRecv | Direction::SendOnly))
}

/// The callee side's direction under `early_media`, from the callee's view,
/// for a description that sends and receives.
pub fn narrowed(early_media: Option<Direction>) -> Direction {
    early_media.unwrap_or(Direction::SendRecv)
}

/// The caller's direction under the attached dialog's `early_media`, for a
/// caller who sends and receives: what the callee may send, she receives.
pub fn toward_caller(early_media: Option<Direction>) -> Direction {
    match narrowed(early_media) {
        Direction::SendOnly => Direction::RecvOnly,
        Direction::RecvOnly => Direction::SendOnly,
        other => other,
    }
}

impl Model {
    /// The table of a call whose caller offered from `alice` in both
    /// directions: her side told once, at her INVITE.
    pub fn new(alice: SocketAddr) -> Self {
        Self {
            dialogs: Vec::new(),
            clock: 0,
            alice,
            callee: Side::default(),
            caller: Side { held: Some(Held::At(alice, Direction::SendRecv)), changes: 1 },
            untracked: 0,
            closed_at_answer: 0,
            closings: 0,
            answered: false,
            rerouted_past_narrowing: false,
        }
    }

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

    /// Dialog `tag` states, on one message: a description at `at` when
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
                if self.tracked() >= TRACKED && !self.make_room(described) {
                    self.untracked += 1;
                    return;
                }
                let dropped = self.index(tag);
                let fresh = Dialog {
                    tag: tag.to_string(),
                    at,
                    described: false,
                    early_media: None,
                    rank: 0,
                    tracked: true,
                    live: true,
                    returned: dropped.is_some(),
                };
                if let Some(i) = dropped {
                    self.dialogs.remove(i);
                }
                self.dialogs.push(fresh);
                self.dialogs.len() - 1
            }
        };
        self.clock += 1;
        let clock = self.clock;
        if let Some(d) = self.dialogs.get_mut(at_index) {
            let differs = described && (!d.described || d.at != at);
            let new_claim = early_media.is_some() && claims(early_media) && !claims(d.early_media);
            if described {
                d.described = true;
                d.at = at;
            }
            if early_media.is_some() {
                d.early_media = early_media;
            }
            if differs || new_claim {
                d.rank = clock;
            }
        }
        self.settle();
    }

    /// Dialog `tag` states, inside its early dialog (an UPDATE, the 200 to a
    /// PRACK or an UPDATE), a description at `at` when `described`, and
    /// `early_media` where the message carries the header: a dialog the
    /// table tracks alone takes it, since only a provisional brings a dialog
    /// to the table.
    pub fn states_inside(
        &mut self,
        tag: &str,
        at: SocketAddr,
        described: bool,
        early_media: Option<Direction>,
    ) {
        if self.dialog(tag).is_some_and(|d| d.tracked && d.live) {
            self.states(tag, at, described, early_media);
        }
    }

    /// Room for a newcomer that states a description when `described`: the
    /// undescribed dialog the table took first (a dialog taken again after
    /// it was dropped is taken last), else, for a described newcomer alone,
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

    /// The attempt's leg failed: every one of its dialogs ends, and the
    /// relay is told nothing, on either side. Where `rerouted`, whether the
    /// dialog attached at the failure left a narrowing behind is kept.
    pub fn fails(&mut self, rerouted: bool) {
        let narrowing = self
            .attached()
            .is_some_and(|d| d.early_media.is_some_and(|em| em != Direction::SendRecv));
        self.rerouted_past_narrowing |= rerouted && narrowing;
        for d in &mut self.dialogs {
            d.live = false;
        }
    }

    /// The call dials again after a failed attempt: both sides as the new
    /// attempt stands, a callee side that held an address closed.
    pub fn dials(&mut self) {
        self.settle();
    }

    /// What both sides hold before the answer: the callee side the attached
    /// dialog's address under its early media, else closed once anything was
    /// held; the caller side her address in her direction under it.
    fn settle(&mut self) {
        let callee = match self.attached() {
            Some(d) => Some(Held::At(d.at, narrowed(d.early_media))),
            None => self.callee.held.map(|_| Held::Closed),
        };
        self.hold_callee(callee);
        self.settle_caller();
    }

    fn settle_caller(&mut self) {
        let direction = match (self.answered, self.attached()) {
            (false, Some(d)) => toward_caller(d.early_media),
            _ => Direction::SendRecv,
        };
        self.caller.hold(Some(Held::At(self.alice, direction)));
    }

    fn hold_callee(&mut self, next: Option<Held>) {
        if self.callee.hold(next) && next == Some(Held::Closed) {
            self.closings += 1;
        }
    }

    /// Dialog `tag` at `at` answers 2xx: with a description in `direction`
    /// when `described`, else its own last answer, held where the table
    /// still tracks its description, else closed and counted. The caller
    /// side takes her own direction.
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
        self.hold_callee(Some(next));
        self.settle_caller();
    }
}
