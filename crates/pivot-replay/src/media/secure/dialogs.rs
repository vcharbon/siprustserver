//! What the exchanges of each dialog of a leg settled. Several callees may
//! answer one INVITE, each on a dialog of its own with a session of its own
//! (RFC 3261 §13.2.1): one is in use, that of the last exchange settled until
//! a 2xx chooses. Pure.

use std::collections::BTreeMap;

use super::exchange::{DialogId, Exchange};

/// What a dialog settled so far, `S` what an exchange settles on.
#[derive(Clone)]
pub(in crate::media) struct Session<S> {
    /// The place of the offer answered last, 0 before any, and that of the
    /// request whose refusal undoes its exchange.
    settled: u64,
    by: u64,
    in_force: Option<S>,
}

impl<S> Session<S> {
    pub(in crate::media) fn in_force(&self) -> Option<&S> {
        self.in_force.as_ref()
    }

    /// Whether an offer later than the one at `of` was answered: no answer to
    /// the earlier one changes the session any more.
    pub(super) fn is_past(&self, of: u64) -> bool {
        self.settled > of
    }
}

struct Dialog<S> {
    /// The place of the INVITE that made it, 0 where the leg saw none.
    made_by: u64,
    /// Whether a 2xx to that INVITE accepted it.
    confirmed: bool,
    session: Session<S>,
}

/// A session as the first exchange of the request at `by` found it.
struct Before<S> {
    by: u64,
    dialog: DialogId,
    session: Session<S>,
}

/// The dialogs of a leg.
pub(in crate::media) struct Dialogs<S> {
    held: BTreeMap<DialogId, Dialog<S>>,
    used: Option<DialogId>,
    before: Vec<Before<S>>,
}

impl<S> Default for Dialogs<S> {
    fn default() -> Self {
        Self { held: BTreeMap::new(), used: None, before: Vec::new() }
    }
}

impl<S: Clone> Dialogs<S> {
    fn session(&self, dialog: &DialogId) -> Option<&Session<S>> {
        self.held.get(dialog).map(|held| &held.session)
    }

    /// The session of the dialog in use.
    pub(in crate::media) fn in_use(&self) -> Option<&Session<S>> {
        self.session(self.used.as_ref()?)
    }

    /// The session an answer to the request at `of` is given in: that of
    /// `dialog`, or of the one an earlier answer to that INVITE made.
    pub(super) fn answered_in(&self, dialog: Option<&DialogId>, of: u64) -> Option<&Session<S>> {
        if let Some(dialog) = dialog {
            return self.session(dialog);
        }
        let used = self.used.as_ref().and_then(|used| self.held.get(used));
        let made = used.into_iter().chain(self.held.values()).find(|held| held.made_by == of);
        made.map(|held| &held.session)
    }

    /// The sessions whose media flows: that of the dialog in use, and while
    /// its INVITE is pending in `exchange` those of its other dialogs.
    pub(super) fn heard<'d>(&'d self, exchange: &'d Exchange) -> impl Iterator<Item = &'d S> {
        let is_heard = move |(dialog, held): &(&DialogId, &Dialog<S>)| {
            self.used.as_ref() == Some(dialog) || exchange.is_pending(held.made_by)
        };
        self.held.iter().filter(is_heard).filter_map(|(_, held)| held.session.in_force())
    }

    /// The offer at `of`, which a refusal of the request at `by` undoes, is
    /// answered on `dialog`, which the INVITE at `made_by` made where the
    /// answer is to that: the session the answer changes. `None` where it
    /// changes none, being the INVITE's again after a later exchange or after
    /// the 2xx (RFC 3261 §13.2.1, RFC 3311 §5.1).
    pub(in crate::media) fn answered(
        &mut self,
        dialog: &DialogId,
        (of, by): (u64, u64),
        made_by: Option<u64>,
    ) -> Option<&Session<S>> {
        let held = self.held.entry(dialog.clone()).or_insert_with(|| Dialog {
            made_by: made_by.unwrap_or(0),
            confirmed: false,
            session: Session { settled: 0, by: 0, in_force: None },
        });
        let is_repeated = held.confirmed && made_by.is_some() && held.session.settled == of;
        if held.session.is_past(of) || is_repeated {
            return None;
        }
        if !self.before.iter().any(|before| before.by == by && before.dialog == *dialog) {
            let session = held.session.clone();
            self.before.push(Before { by, dialog: dialog.clone(), session });
        }
        (held.session.settled, held.session.by) = (of, by);
        Some(&held.session)
    }

    /// That session has `in_force` from now on, and its dialog is in use.
    pub(in crate::media) fn settles(&mut self, dialog: &DialogId, in_force: S) {
        let Some(held) = self.held.get_mut(dialog) else { return };
        held.session.in_force = Some(in_force);
        self.used = Some(dialog.clone());
    }

    /// The request at `place` is accepted on `dialog`, which is the one in use
    /// from its first 2xx on where that INVITE `made` it.
    pub(in crate::media) fn accepted(&mut self, place: u64, dialog: &DialogId, made: bool) {
        self.before.retain(|before| before.by != place);
        let Some(held) = self.held.get_mut(dialog).filter(|_| made) else { return };
        let is_first = !std::mem::replace(&mut held.confirmed, true);
        if is_first && held.session.in_force.is_some() {
            self.used = Some(dialog.clone());
        }
    }

    /// The request at `place` is refused: what it settled last is undone (RFC
    /// 3264 §8), and a session another request settled since stays. The
    /// dialogs an INVITE made are over.
    pub(in crate::media) fn refused(&mut self, place: u64) {
        self.held.retain(|_, held| held.made_by != place);
        self.used = self.used.take().filter(|used| self.held.contains_key(used));
        let is_its = |before: &Before<S>| before.by == place;
        let Some(at) = self.before.iter().position(is_its) else { return };
        let Before { dialog, session, .. } = self.before.remove(at);
        if let Some(held) = self.held.get_mut(&dialog).filter(|held| held.session.by == place) {
            held.session = session;
        }
    }
}
