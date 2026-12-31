//! The answers to a CANCEL of an active INVITE server transaction (RFC 3261
//! §9.2) under a consumer that releases them: the transaction takes its 487
//! at once — Completed, the `Cancelled` event handed up — while the CANCEL's
//! 200 and the INVITE's 487 wait until the consumer releases them
//! ([`TransactionLayer::release_cancel`]) or until `cancel_bound_ms` past the
//! CANCEL, whichever comes first. A copy of the CANCEL or of the INVITE that
//! arrives meanwhile is absorbed with nothing sent: the held answers answer
//! it. On release the 487 starts its Timer G ladder and its Timer H hold. A
//! transaction that leaves the map holding them owes the CANCEL its 200
//! (§9.2), and the 487 unless another node serves the call: both are sent at
//! the end of the layer's turn.
//!
//! A re-INVITE whose CANCEL leaves its final to the consumer
//! (`consumer_ends_cancelled_reinvite`) is held so at any bound, and stays
//! active until the release: [`CancelledInvite::End`] sends the 487 and
//! completes it as above; [`CancelledInvite::Keep`] drops the 487 and leaves
//! the INVITE to the consumer's own final. Its bound sends the CANCEL's 200
//! alone, whose copies it then answers again, and keeps the 487 for the
//! release however late the consumer's turn runs: only a release that never
//! comes, 64·T1 past the CANCEL (§9.1), ends the INVITE with it.
//!
//! [`TransactionLayer::release_cancel`]: crate::TransactionLayer::release_cancel

use sip_clock::{deadline, delay_queue};
use tokio::time::Instant;

use call::TxnKind;

use super::home::{HomeId, Homes};
use super::key::{ServerTxnId, ServerTxnKey};
use super::owner::Owner;
use super::txn::{HeldAs, Timer, TxnRef, UnsentCancel};
use crate::timers::ms;

/// What the release of a CANCEL's held answers does with the cancelled INVITE
/// left open for its consumer
/// ([`TransactionConfig::consumer_ends_cancelled_reinvite`](crate::TransactionConfig)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelledInvite {
    /// The INVITE ends with the layer's 487 (RFC 3261 §9.2).
    End,
    /// The INVITE stays active: the consumer answers it with the final the
    /// CANCEL it relayed draws (§16.10).
    Keep,
}

impl Owner {
    /// Whether the answers to a CANCEL are held rather than sent.
    pub(super) fn holds_cancel_answers(&self) -> bool {
        self.cancel_bound_ms > 0
    }

    /// The bound held answers wait for their release: `cancel_bound_ms`,
    /// else, for an INVITE left open, the §17.2.1 bound.
    fn answers_bound(&self) -> u64 {
        match self.cancel_bound_ms {
            0 => crate::timers::TRYING_BOUND,
            bound => bound,
        }
    }

    /// Hold `answers` on the server INVITE transaction `key` names and arm
    /// their bound ([`Self::answers_bound`]).
    pub(super) fn hold_cancel_answers(&mut self, key: &ServerTxnKey, answers: UnsentCancel) {
        let bound = self.answers_bound();
        let Some(txn) = self.server_mut(key.id()) else { return };
        let opened = txn.created_at;
        let held_as = answers.held_as.clone();
        txn.unsent_cancel = Some(Box::new(answers));
        self.held_cancels.insert(held_as, key.clone());
        let at = deadline::after(Instant::now(), ms(bound));
        delay_queue::insert_at(&mut self.timers, Timer::CancelBound(key.clone(), opened), at);
    }

    /// Whether the server transaction `id` names still holds the answers to
    /// a CANCEL.
    pub(super) fn holds_cancel(&self, id: ServerTxnId<'_>) -> bool {
        self.server(id).is_some_and(|t| t.unsent_cancel.is_some())
    }

    /// The bound of the transaction `key` names, opened at `opened`, passed:
    /// its held answers leave unless they already did. Of an INVITE left open
    /// whose CANCEL's 200 is still held, only that 200 leaves, and the 487
    /// waits for the release to 64·T1 past the CANCEL.
    pub(super) async fn fire_cancel_bound(
        &mut self,
        homes: &Homes,
        key: &ServerTxnKey,
        opened: Instant,
    ) {
        if !self.server(key.id()).is_some_and(|t| t.created_at == opened) {
            return;
        }
        if self.send_cancel_ok_alone(homes, key, opened).await {
            self.told_bound(TxnRef::Server(key.id()));
            return;
        }
        if self.send_held_cancel(homes, key, CancelledInvite::End).await {
            self.told_bound(TxnRef::Server(key.id()));
        }
    }

    /// Send the held CANCEL's 200 of the INVITE left open that `key` names,
    /// opened at `opened`, keeping its 487 for the release, and arm the bound
    /// that ends it with no release 64·T1 past the CANCEL; `false` when the
    /// INVITE is not left open or its 200 already left.
    async fn send_cancel_ok_alone(
        &mut self,
        homes: &Homes,
        key: &ServerTxnKey,
        opened: Instant,
    ) -> bool {
        let Some(txn) = self.server_mut(key.id()) else { return false };
        let home = txn.home;
        let Some(held) = txn.unsent_cancel.as_mut() else { return false };
        if !held.invite_open {
            return false;
        }
        let Some((buf, dest)) = held.cancel_ok.take() else { return false };
        let call_id = held.held_as.0.clone();
        self.send_buffer((homes, home), &call_id, &buf, dest).await;
        let rest = crate::timers::TIMER_B.saturating_sub(self.answers_bound());
        let at = deadline::after(Instant::now(), ms(rest));
        delay_queue::insert_at(&mut self.timers, Timer::CancelBound(key.clone(), opened), at);
        true
    }

    /// What a transaction of `home` leaving the map with `held` owes: queued
    /// for the end of the turn.
    pub(super) fn owe_held_cancel(&mut self, held: UnsentCancel, home: HomeId) {
        self.held_cancels.remove(&held.held_as);
        let (call_id, ..) = held.held_as;
        let owed = held.cancel_ok.into_iter().chain(held.terminated);
        self.owed_sends.extend(owed.map(|(buf, dest)| (call_id.clone(), buf, dest, home)));
    }

    /// The server transaction `key` names leaves for another node, which
    /// serves its INVITE's final: of what it holds only the CANCEL's 200 is
    /// owed.
    pub(super) fn waive_held_final(&mut self, key: &ServerTxnKey) {
        if let Some(held) = self.server_mut(key.id()).and_then(|t| t.unsent_cancel.as_mut()) {
            held.terminated = None;
        }
    }

    /// Send what transactions that left the map this turn owed.
    pub(super) async fn flush_owed_sends(&mut self, homes: &Homes) {
        while let Some((call_id, buf, dest, home)) = self.owed_sends.pop_front() {
            self.send_buffer((homes, home), &call_id, &buf, dest).await;
        }
    }

    /// Send the answers held for the INVITE `held_as` names, of the home it
    /// names and no other, the INVITE left open ending as `invite` says;
    /// `true` when they left.
    pub(super) async fn release_held_cancel(
        &mut self,
        homes: &Homes,
        held_as: &HeldAs,
        invite: CancelledInvite,
    ) -> bool {
        let Some(key) = self.held_cancels.get(held_as).cloned() else { return false };
        self.send_held_cancel(homes, &key, invite).await
    }

    /// Send the answers the transaction `key` names holds, then start the
    /// 487's Timer G and Timer H (RFC 3261 §17.2.1); `true` when they left.
    /// An INVITE left open takes the 487 as its final under
    /// [`CancelledInvite::End`] while it holds none, and keeps no 487 under
    /// [`CancelledInvite::Keep`].
    pub(super) async fn send_held_cancel(
        &mut self,
        homes: &Homes,
        key: &ServerTxnKey,
        invite: CancelledInvite,
    ) -> bool {
        let Some((held, home)) = self
            .server_mut(key.id())
            .and_then(|t| t.unsent_cancel.take().map(|held| (held, t.home)))
        else {
            return false;
        };
        self.held_cancels.remove(&held.held_as);
        let UnsentCancel { cancel_ok, terminated, held_as: (call_id, ..), invite_open } = *held;
        let homed = (homes, home);
        if let Some((buf, dest)) = cancel_ok {
            self.send_buffer(homed, &call_id, &buf, dest).await;
        }
        let ends = !invite_open
            || (invite == CancelledInvite::End
                && self.server(key.id()).is_some_and(|t| t.state.is_active()));
        if let Some((buf, dest)) = terminated.filter(|_| ends) {
            if invite_open {
                self.complete_with_487(key.id(), buf.clone());
            }
            self.send_buffer(homed, &call_id, &buf, dest).await;
            self.arm_final_hold(key.id(), TxnKind::Invite, 487);
        }
        true
    }
}
