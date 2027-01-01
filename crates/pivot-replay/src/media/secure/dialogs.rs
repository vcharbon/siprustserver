//! What the exchanges of each dialog of a leg settled. Several callees may
//! answer one INVITE, each on a dialog of its own with a session of its own
//! (RFC 3261 §13.2.1): one is in use, that of the last exchange settled until
//! a 2xx chooses. Pure.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use srtp::Suite;

use super::exchange::{DialogId, Exchange};
use super::taken::Line;

/// A session's keys and addresses, each side's as it last stated them.
#[derive(Clone)]
pub(super) struct InForce {
    pub(super) suite: Suite,
    pub(super) own: Line,
    pub(super) far: Line,
    /// The party's description before its keys were written in it, and the draw
    /// they are of.
    pub(super) text: String,
    pub(super) draw: u64,
    /// Where each side takes its RTP. The party's is `None` in it for the
    /// unspecified address, one it may move to as to any other; the system's
    /// is the last it stated.
    pub(super) own_at: Option<SocketAddr>,
    pub(super) far_at: Option<SocketAddr>,
    /// The places of the two keys' contexts.
    pub(super) sending: usize,
    pub(super) receiving: usize,
}

/// A key the system stated: in the exchange of which request, and where it
/// took its RTP.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Served {
    of: u64,
    at: Option<SocketAddr>,
    receiving: usize,
}

/// What a dialog settled so far.
#[derive(Clone, Default)]
pub(super) struct Session {
    /// The place of the request whose offer was answered last, 0 before any.
    settled: u64,
    in_force: Option<InForce>,
    served: Vec<Served>,
}

impl Session {
    pub(super) fn in_force(&self) -> Option<&InForce> {
        self.in_force.as_ref()
    }

    /// Whether an offer later than that of the request at `of` was answered:
    /// no answer to the earlier one changes the session any more.
    pub(super) fn is_past(&self, of: u64) -> bool {
        self.settled > of
    }

    /// Whether the system stated its key at `receiving` before, other than in
    /// the same exchange from the same address `at`.
    pub(super) fn had(&self, of: u64, at: Option<SocketAddr>, receiving: usize) -> bool {
        let is_this = |served: &Served| (served.of, served.at) == (of, at);
        self.served.iter().any(|served| served.receiving == receiving && !is_this(served))
    }

    /// The offer of the request at `of` is answered, and settles on `in_force`.
    fn settles(&mut self, of: u64, in_force: InForce) {
        let served = Served { of, at: in_force.far_at, receiving: in_force.receiving };
        if !self.served.contains(&served) {
            self.served.push(served);
        }
        self.in_force = Some(in_force);
    }
}

struct Dialog {
    /// The place of the INVITE that made it, 0 where the leg saw none.
    made_by: u64,
    /// Whether a 2xx to that INVITE accepted it.
    confirmed: bool,
    session: Session,
}

/// A session as a request that may change it found it.
struct Before {
    place: u64,
    dialog: DialogId,
    session: Session,
}

/// The dialogs of a leg.
#[derive(Default)]
pub(super) struct Dialogs {
    held: BTreeMap<DialogId, Dialog>,
    used: Option<DialogId>,
    before: Vec<Before>,
}

impl Dialogs {
    fn session(&self, dialog: &DialogId) -> Option<&Session> {
        self.held.get(dialog).map(|held| &held.session)
    }

    /// The session of the dialog in use.
    pub(super) fn in_use(&self) -> Option<&Session> {
        self.session(self.used.as_ref()?)
    }

    /// The session an answer to the request at `of` is given in: that of
    /// `dialog`, or of the one an earlier answer to that INVITE made.
    pub(super) fn answered_in(&self, dialog: Option<&DialogId>, of: u64) -> Option<&Session> {
        if let Some(dialog) = dialog {
            return self.session(dialog);
        }
        let used = self.used.as_ref().and_then(|used| self.held.get(used));
        let made = used.into_iter().chain(self.held.values()).find(|held| held.made_by == of);
        made.map(|held| &held.session)
    }

    /// The sessions whose media flows: that of the dialog in use, and while
    /// its INVITE is pending in `exchange` those of its other dialogs.
    pub(super) fn heard<'d>(&'d self, exchange: &'d Exchange) -> impl Iterator<Item = &'d InForce> {
        let is_heard = move |(dialog, held): &(&DialogId, &Dialog)| {
            self.used.as_ref() == Some(dialog) || exchange.is_pending(held.made_by)
        };
        self.held.iter().filter(is_heard).filter_map(|(_, held)| held.session.in_force())
    }

    /// The request at `place`, which may change the session, crosses on
    /// `dialog`.
    pub(super) fn asked(&mut self, place: u64, dialog: &DialogId) {
        let session = self.session(dialog).cloned().unwrap_or_default();
        self.before.push(Before { place, dialog: dialog.clone(), session });
    }

    /// The offer of the request at `of` is answered on `dialog`, which the
    /// INVITE at `made_by` made where the answer is to that: the session the
    /// answer changes. `None` where it changes none, being the INVITE's again
    /// after a later exchange or after the 2xx (RFC 3261 §13.2.1, RFC 3311
    /// §5.1).
    pub(super) fn answered(
        &mut self,
        dialog: &DialogId,
        of: u64,
        made_by: Option<u64>,
    ) -> Option<&Session> {
        let held = self.held.entry(dialog.clone()).or_insert_with(|| Dialog {
            made_by: made_by.unwrap_or(0),
            confirmed: false,
            session: Session::default(),
        });
        let is_repeated = held.confirmed && made_by.is_some() && held.session.settled == of;
        if held.session.is_past(of) || is_repeated {
            return None;
        }
        held.session.settled = of;
        Some(&held.session)
    }

    /// That session has `in_force` from now on, and its dialog is in use.
    pub(super) fn settles(&mut self, dialog: &DialogId, of: u64, in_force: InForce) {
        let Some(held) = self.held.get_mut(dialog) else { return };
        held.session.settles(of, in_force);
        self.used = Some(dialog.clone());
    }

    /// The request at `place` is accepted on `dialog`, which is the one in use
    /// from its first 2xx on where that INVITE `made` it.
    pub(super) fn accepted(&mut self, place: u64, dialog: &DialogId, made: bool) {
        self.before.retain(|before| before.place != place);
        let Some(held) = self.held.get_mut(dialog).filter(|_| made) else { return };
        let is_first = !std::mem::replace(&mut held.confirmed, true);
        if is_first && held.session.in_force.is_some() {
            self.used = Some(dialog.clone());
        }
    }

    /// The request at `place` is refused: its dialog's session is the one it
    /// found, whatever an early answer settled (RFC 3264 §8), but for a later
    /// exchange that was accepted meanwhile. The dialogs an INVITE made are
    /// over.
    pub(super) fn refused(&mut self, place: u64) {
        let Some(at) = self.before.iter().position(|before| before.place == place) else { return };
        let Before { dialog, session, .. } = self.before.remove(at);
        if dialog.is_open() {
            self.held.retain(|_, held| held.made_by != place);
            self.used = self.used.take().filter(|used| self.held.contains_key(used));
        } else if let Some(held) = self.held.get_mut(&dialog) {
            if !held.session.is_past(place) {
                held.session = session;
            }
        }
    }
}
