//! Admission against the deferred backlog (ADR-0037 item 6): a new INVITE
//! arriving while the backlog holds its class's ceiling is refused
//! statelessly, before the 100 Trying and before any transaction exists, so
//! the retry deque stays bounded while the consumer is not draining the
//! output queue. The refusal and its memo are the node's shared
//! [`InviteRefusals`]: every later copy of one INVITE draws the same refusal,
//! whichever stage refused it first, and its ACK ends here.

use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;

use sip_message::SipRequest;

use crate::invite_class::InviteClass;

use super::home::{HomeId, Homes};
use super::new_call_gate::Carried;
use super::owner::Owner;
use super::refusals::{Admission, RefusedCopy};

/// Ceilings on the deferred backlog (the critical events a full output queue
/// holds for later), in events, and the classifier a new INVITE is judged
/// with. A CANCEL, an ACK, a response and every event the layer emits for a
/// transaction it already holds are never refused; a retransmission of an
/// admitted INVITE matches its transaction first and is never judged.
#[derive(Debug, Clone, Copy)]
pub struct DeferredBound {
    /// The ceiling for [`InviteClass::Normal`].
    pub normal: usize,
    /// The ceiling for [`InviteClass::Emergency`] and
    /// [`InviteClass::InDialog`]: this layer cannot tell a dialog the
    /// consumer holds from one it never had, and a 503 leaves an existing
    /// dialog in place (RFC 3261 §12.2.1.2, §14.1). Read as at least
    /// `normal`.
    pub emergency: usize,
    /// The class of an INVITE no transaction holds.
    pub class_of: fn(&SipRequest) -> InviteClass,
}

impl DeferredBound {
    /// The ceiling an INVITE of `class` is refused at.
    fn ceiling(&self, class: InviteClass) -> usize {
        match class {
            InviteClass::Normal => self.normal,
            InviteClass::Emergency | InviteClass::InDialog => self.emergency.max(self.normal),
        }
    }

    /// Whether an INVITE of `class` is refused while `deferred` events wait.
    pub fn refuses(&self, class: InviteClass, deferred: usize) -> bool {
        deferred >= self.ceiling(class)
    }
}

/// Whether the new INVITE judged now is admitted: no transaction is opened
/// for one that is not.
pub(super) enum NewInvite {
    /// Answered with the node's refusal.
    Refused,
    /// Admitted; `held` when the shared refusals hold its identity for the
    /// transaction about to open.
    Admitted { held: bool },
}

impl Owner {
    /// Judge the INVITE `req`, which no transaction holds, against the node's
    /// refusals: a copy of a refused INVITE draws that refusal again on the
    /// RFC schedule (ADR-0063 §1), and nothing past it, whatever
    /// the backlog holds now — the caller has its final, or will have it from
    /// this copy, and a call admitted behind it would ring for no one; past its
    /// class's ceiling, or while the consumer's new-call gate refuses its class
    /// ([`NewCallGate`](super::NewCallGate)), it is refused now, counted once
    /// under the stage that refused it. A refusal leaves from `home`, the one
    /// the INVITE arrived on, to `dest`, its response target (RFC 3261
    /// §18.2.2), before any 100 Trying.
    pub(super) async fn judge_new_invite(
        &mut self,
        (homes, home): (&Homes, HomeId),
        req: &SipRequest,
        dest: SocketAddr,
    ) -> NewInvite {
        let Some(refusals) = self.refusals.clone() else {
            return NewInvite::Admitted { held: false };
        };
        let backlog = self.backlog_refuses(req);
        let gate = match backlog {
            Some(_) => None,
            None => {
                let on = self.on_stream.as_ref().map(|on| Carried {
                    behind: on.behind,
                    crowded: self.stream_gate.is_crowded(),
                });
                self.new_call_gate.as_ref().and_then(|g| g.refuses(req, &self.event_ages, on))
            }
        };
        match refusals.admit(req, backlog.is_some() || gate.is_some()) {
            Admission::Admit { held } => return NewInvite::Admitted { held },
            Admission::Repeat(RefusedCopy::Absorbed) => return NewInvite::Refused,
            Admission::Repeat(RefusedCopy::Answered) => {
                self.metrics.refused_copies.fetch_add(1, Relaxed);
            }
            Admission::Refuse => match (backlog, gate) {
                (Some(class), _) => self.metrics.deferred_refused.add(class.index()),
                (None, Some(class)) => self.metrics.new_call_gate_refused.add(class.index()),
                (None, None) => {}
            },
        }
        match refusals.answer(req) {
            Ok(refusal) => {
                let homed = (homes, home);
                self.send_buffer(homed, req.call_id().as_str(), refusal.image(), dest).await
            }
            Err(e) => tracing::warn!(error = %e, "INVITE refusal not sent: its lines make none"),
        }
        NewInvite::Refused
    }

    /// The class `req` is refused under when the backlog holds that class's
    /// ceiling now; `None` while it has room.
    fn backlog_refuses(&self, req: &SipRequest) -> Option<InviteClass> {
        let bound = self.deferred_bound.as_ref()?;
        let backlog = self.deferred_events.len();
        // Below the normal ceiling no class is refused: no INVITE is
        // classified on the uncongested path.
        if backlog < bound.normal {
            return None;
        }
        let class = (bound.class_of)(req);
        bound.refuses(class, backlog).then_some(class)
    }

    /// Whether `ack`, matching no transaction, acknowledges a refusal of the
    /// last 64·T1: it ends here, as a transaction's ACK to its non-2xx final
    /// would (RFC 3261 §17.2.1).
    pub(super) fn acknowledges_refusal(&self, ack: &SipRequest) -> bool {
        self.refusals.as_ref().is_some_and(|r| r.remembers() && r.refused(ack))
    }

    /// Release the shared refusals' hold on the identity of a leaving
    /// transaction that [`judge_new_invite`](Self::judge_new_invite) admitted.
    pub(super) fn release_hold(&self, branch: &str, call_id: &str, from_tag: &str) {
        if let Some(refusals) = &self.refusals {
            refusals.release(branch, call_id, from_tag);
        }
    }
}
