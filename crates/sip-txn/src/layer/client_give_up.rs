//! A client transaction's give-up (RFC 3261 §17.1): the deadline it is armed
//! with (Timer B/F, or the INVITE bound from a first provisional), the TU's
//! first-response deadline on an initial INVITE (ADR-0044), and the `Timeout`
//! the TU is told, naming which request drew no final.

use call::{TxnKind, TxnTimeoutKind};
use sip_message::SipRequest;

use crate::event::TransactionEvent;
use crate::timers::{ms, T1, T2, TIMER_B, TIMER_F};

use super::lifetime::Hold;
use super::owner::Owner;
use super::txn::{Timer, Transaction, TxnRef, TxnState};

impl Owner {
    pub(super) fn fire_timeout(&mut self, branch: &str) {
        let Some(event) = self.timeout_event(branch) else { return };
        let reported = self.clients.get(branch).is_some_and(|t| t.dead_hop_reported);
        if !reported {
            // Critical: the give-up fires once, so nothing re-fires — a dropped
            // Timeout would strand the leg until the 1 h GlobalDuration.
            self.emit_critical(event);
        }
        self.give_up(branch);
    }

    /// Arm the first-response deadline of `invite`, on `branch`, whose first
    /// copy left `age_ms` ago and which is given up on `max_ms` from now: an
    /// initial INVITE's alone, and none past its give-up.
    pub(super) fn arm_first_response(
        &mut self,
        branch: &str,
        invite: &SipRequest,
        max_ms: u64,
        age_ms: u64,
    ) {
        let deadline_ms = left_past_a_repeat(self.invite_first_response_timeout_ms, age_ms);
        if invite.to().tag().is_none() && deadline_ms <= max_ms {
            self.arm(Timer::FirstResponse(branch.to_string()), ms(deadline_ms));
        }
    }

    /// The TU's first-response deadline on an initial INVITE (ADR-0044): a
    /// branch still unanswered is reported dead to the TU, once, and the
    /// transaction keeps Timer A to Timer B, where it gives up unreported. A
    /// branch a `100 Trying` alone answered is reported alive
    /// ([`TransactionEvent::HopAlive`]). The dead hop's report is critical, as
    /// the deadline fires once.
    pub(super) fn fire_first_response(&mut self, branch: &str) {
        let Some(t) = self.clients.get(branch).filter(|t| {
            t.kind == TxnKind::Invite
                && t.state.is_active()
                && !t.lifetime.gave_up()
                && !t.dead_hop_reported
        }) else {
            return;
        };
        if t.state == TxnState::Proceeding {
            if let (false, Some(call_ref), Some(leg_id)) =
                (t.past_trying, t.call_ref.clone(), t.leg_id.clone())
            {
                // Ordinary: a lost notice leaves the TU on its own deadlines.
                let incarnation_mark = t.incarnation_mark.clone();
                self.emit(TransactionEvent::HopAlive {
                    branch: branch.to_string(),
                    call_ref,
                    leg_id,
                    incarnation_mark,
                });
            }
            return;
        }
        let Some(event) = self.timeout_event(branch) else { return };
        self.emit_critical(event);
        if let Some(t) = self.clients.get_mut(branch) {
            t.dead_hop_reported = true;
        }
    }

    /// The `Timeout` the active client txn at `branch` reports, `None` once it
    /// took a final or gave up.
    fn timeout_event(&self, branch: &str) -> Option<TransactionEvent> {
        let t =
            self.clients.get(branch).filter(|t| t.state.is_active() && !t.lifetime.gave_up())?;
        Some(self.timeout_of(t))
    }

    /// The `Timeout` of the client transaction `t`.
    pub(super) fn timeout_of(&self, t: &Transaction) -> TransactionEvent {
        TransactionEvent::Timeout {
            branch: t.branch().to_string(),
            call_ref: t.call_ref.clone(),
            leg_id: t.leg_id.clone(),
            incarnation_mark: t.incarnation_mark.clone(),
            // Every transaction names its method (RFC 3261 §17.1: the TU is
            // told which request drew no answer) — a BYE's Timer F is not an
            // OPTIONS's.
            method: Some(t.method.to_string()),
            cseq: t.cseq,
            destination: t.destination,
            peer: t.peer.as_ref().map(|peer| peer.name.clone()),
            kind: t.timeout_kind,
        }
    }

    /// End the client txn at `branch` on its give-up. A non-INVITE is deleted.
    /// An INVITE stops retransmitting and is held [`Hold::GaveUp`], 64·T1. In
    /// Proceeding that is RFC 3261 §9.1's wait: the TU abandons it with a
    /// CANCEL, which still matches it (and restarts the hold), and the final
    /// that CANCEL provokes is ACKed (§17.1.1.3) and handed up, Timer D
    /// replacing the hold. In Calling it is a robustness hold:
    /// its CANCEL stays held unless a late provisional arrives, a late
    /// non-2xx final is ACKed, and a late 2xx to a re-INVITE is absorbed
    /// (RFC 6026 §7.2, `Transaction::owes_2xx_nothing`).
    fn give_up(&mut self, branch: &str) {
        let retransmit = match self.clients.get_mut(branch) {
            Some(t) if t.kind == TxnKind::Invite => {
                t.ladder = None;
                t.retransmit_key.take()
            }
            _ => {
                self.delete_txn(TxnRef::Client(branch));
                return;
            }
        };
        self.cancel_timer(retransmit);
        self.hold(TxnRef::Client(branch), Hold::GaveUp);
    }

    /// RFC 3261 §17.1 client-transaction timeout plus the [`TxnTimeoutKind`] its
    /// expiry emits. EVERY client txn is armed with the §17.1 failure-detection
    /// timer — §17.1.1.2 scopes Timer B to Calling, so an INVITE drawing no
    /// response of any kind is an unanswered hop, not a responding peer, and
    /// gives up at 64·T1; the TU's first-response deadline rides beside it
    /// ([`Owner::fire_first_response`], ADR-0044). The window `invite_initial_timeout_ms` owns opens at an INVITE's first
    /// provisional, where [`Owner::rearm_invite_bound`] arms it — initial and
    /// in-dialog alike, since a peer that answered 1xx has left Calling; a
    /// non-INVITE never leaves Timer F.
    pub(super) fn client_timeout(&self, kind: TxnKind, req: &SipRequest) -> (u64, TxnTimeoutKind) {
        match kind {
            // `min`: whichever bound is configured tighter is the deadline
            // and owns the give-up.
            TxnKind::Invite if req.to().tag().is_none() => {
                (TIMER_B.min(self.invite_initial_timeout_ms), TxnTimeoutKind::Response)
            }
            TxnKind::Invite => (TIMER_B, TxnTimeoutKind::Response),
            TxnKind::NonInvite => (TIMER_F, TxnTimeoutKind::Response),
        }
    }

    /// Re-arm an INVITE client txn's give-up from Timer B to the configured
    /// INVITE bound at its FIRST provisional: the txn has left Calling, the
    /// only state Timer B governs (RFC 3261 §17.1.1.2), and a peer that has
    /// answered is not a dead hop — whether the INVITE opens a dialog or
    /// renegotiates one. The bound is the pre-final backstop of every INVITE
    /// in Proceeding, so a renegotiation whose peer rings or goes silent after
    /// its provisional ends on it, not on Timer B.
    ///
    /// The bound is measured from the ORIGINAL SEND, on another node where the
    /// transaction is a seed (`Transaction::invite_left`: its callee's time to
    /// repeat a 2xx at least), so its configured ordering against the app's
    /// setup/no-answer deadline holds however late the provisional arrives. No-op for a non-INVITE, a txn already re-armed —
    /// a second provisional never extends the bound — a txn that gave up, and
    /// one whose hop was already reported dead: it keeps Timer B.
    pub(super) fn rearm_invite_bound(&mut self, branch: &str) {
        let full = self.invite_initial_timeout_ms;
        let remaining = match self.clients.get(branch) {
            Some(t)
                if t.kind == TxnKind::Invite
                    && t.timeout_kind == TxnTimeoutKind::Response
                    && !t.lifetime.gave_up()
                    && !t.dead_hop_reported =>
            {
                let elapsed = u64::try_from(t.created_at.elapsed().as_millis()).unwrap_or(u64::MAX);
                t.invite_left.unwrap_or(full).saturating_sub(elapsed).max(1)
            }
            _ => return,
        };
        let old = self.clients.get_mut(branch).and_then(|t| t.timeout_key.take());
        self.cancel_timer(old);
        let key = self.arm(Timer::ClientTimeout(branch.to_string()), ms(remaining));
        if let Some(txn) = self.clients.get_mut(branch) {
            txn.timeout_key = Some(key);
            txn.timeout_kind = TxnTimeoutKind::Transaction;
        }
    }

    /// Bring the give-up of the INVITE client txn at `branch`, live and in
    /// Proceeding, forward to 64·T1 past the CANCEL that just left on it (RFC
    /// 3261 §9.1: with no final by then the client considers the original
    /// transaction cancelled), where its own bound falls later. No-op for a txn
    /// that gave up or whose hop was reported dead, and where its bound falls
    /// sooner.
    pub(super) fn bound_after_cancel(&mut self, branch: &str) {
        let at = tokio::time::Instant::now() + ms(TIMER_B);
        let later = match self.clients.get(branch) {
            Some(t)
                if t.kind == TxnKind::Invite
                    && t.timeout_kind == TxnTimeoutKind::Transaction
                    && !t.lifetime.gave_up()
                    && !t.dead_hop_reported =>
            {
                t.timeout_key.as_ref().is_some_and(|k| self.timers.deadline(k) > at)
            }
            _ => false,
        };
        if !later {
            return;
        }
        let old = self.clients.get_mut(branch).and_then(|t| t.timeout_key.take());
        self.cancel_timer(old);
        let key = self.arm(Timer::ClientTimeout(branch.to_string()), ms(TIMER_B));
        if let Some(txn) = self.clients.get_mut(branch) {
            txn.timeout_key = Some(key);
        }
    }
}

/// What is left of a deadline of `full_ms` that waits for an answer to an INVITE
/// seeded now, `age_ms` past its first copy: at least [`next_2xx_within`] and T1
/// more, the deadline passed included, and never past `full_ms`. His 2xx may
/// have been lost with the node that sent the INVITE: he absorbs a copy of the
/// INVITE (RFC 6026 §7.1) and is heard at his next 2xx.
pub(super) fn left_past_a_repeat(full_ms: u64, age_ms: u64) -> u64 {
    full_ms.saturating_sub(age_ms).max(next_2xx_within(age_ms) + T1).min(full_ms)
}

/// The longest a callee whose INVITE left `age_ms` ago waits before he repeats
/// his 2xx: his ladder doubles from T1 up to T2 (RFC 3261 §13.3.1.4) and is no
/// older than the INVITE.
fn next_2xx_within(age_ms: u64) -> u64 {
    age_ms.min(T2)
}
