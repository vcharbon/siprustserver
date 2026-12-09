//! What a rule reads of the request record its event settled (ADR-0055 §2):
//! the one a response answers, or a transaction timeout ends, as the engine
//! resolved it before the rules, and whether a response answers the INVITE
//! record its dialog holds.

use crate::event::CallEvent;
use crate::model::RuleContext;

impl<'a> RuleContext<'a> {
    /// The request record the current response answers, as the engine's
    /// dialog gate resolved it ([`Self::resolved`]): kept on the dialog the
    /// response's tags name, or among the requests a retired dialog still
    /// holds — never another dialog's. `None` for any non-response event and
    /// for a response to nothing this stack recorded.
    pub fn answered_record(&self) -> Option<&'a call::RequestRecord> {
        self.response()?;
        self.resolved.record.as_deref().map(|(_, r)| r)
    }

    /// The relay the current response answers ([`Self::answered_record`]
    /// when it records a relay). `None` for a request this stack originated
    /// itself and for any non-response event.
    pub fn relayed_pending(&self) -> Option<call::RequestRecord> {
        self.answered_record().filter(|r| r.is_relay()).cloned()
    }

    /// Does the current response answer a request THIS STACK RELAYED
    /// ([`Self::relayed_pending`])? `false` for a request the B2BUA originated
    /// itself (keepalive OPTIONS, its own PRACK, a REFER-progress NOTIFY) and
    /// for any non-response event.
    pub fn answers_relayed_request(&self) -> bool {
        self.relayed_pending().is_some()
    }

    /// Whether the current response answers the INVITE this stack last sent on
    /// the dialog it names ([`Self::dialog`]): it echoes that INVITE's CSeq,
    /// number and method (RFC 3261 §12.2.1.2, §17.1.3), so the response to a
    /// CANCEL of that INVITE, which shares its number, answers it not. A copy
    /// of the 2xx to an earlier INVITE on that dialog (§13.3.1.4) answers
    /// nothing pending, nor does any response while the INVITE last sent
    /// there waits to leave again after a refusal for now
    /// ([`call::Dialog::retry_waits`]). `false` for any other event and on a
    /// dialog holding no INVITE this stack sent.
    pub fn answers_last_sent_invite(&self) -> bool {
        let (Some(resp), Some(dialog)) = (self.response(), self.dialog()) else { return false };
        let cseq = resp.cseq();
        cseq.method() == sip_message::Method::Invite
            && dialog.retry_waits.is_none()
            && dialog.sent_invite.as_ref().is_some_and(|r| r.outbound_cseq == i64::from(cseq.seq()))
    }

    /// For a `Timeout` event: the request record the timeout settled, as it
    /// stood when its transaction gave up (ADR-0055 §2). `None` for every
    /// other event kind, and for a transaction no record names (a relayed
    /// INVITE, a leg's dialling INVITE). A service rule matching it outranks
    /// the core default for a request the service sent (ADR-0068 §2); keeping
    /// the call after the timeout of a re-INVITE on a leg that carries the
    /// call departs from RFC 3261 §14.1, and the service states why (ADR-0068
    /// §4).
    pub fn timed_out_record(&self) -> Option<&'a call::RequestRecord> {
        matches!(self.event, CallEvent::Timeout { .. })
            .then(|| self.resolved.record.as_deref().map(|(_, r)| r))
            .flatten()
    }
}
