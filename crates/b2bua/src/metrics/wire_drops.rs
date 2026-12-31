//! The wire messages that went nowhere: outbound ones that could not leave
//! (`b2bua_outbound_unsent_total`), legs whose INVITE was never sent for a
//! first-ingress bound it would pass (`b2bua_legs_not_dialled_total`),
//! messages refused for their description
//! (`b2bua_descriptions_past_bound_total`), and
//! inbound ones or own events that named no call (`b2bua_unroutable_*`).

use b2bua_core::rules::relay::PastBound;

use sip_message::PastDescription;

use super::B2buaMetrics;

impl B2buaMetrics {
    /// Count one outbound message that could not leave, for
    /// `b2bua_outbound_unsent_total{reason,kind}`: `reason` is `unaddressable`
    /// or `too_long`, `kind` is `request`, `response` or `datagram`.
    pub fn record_outbound_unsent(&self, reason: &str, kind: &str) {
        self.inner.rows.outbound_unsent.add(&[reason, kind], 1);
    }

    /// The count of one `b2bua_outbound_unsent_total{reason,kind}` row.
    pub fn outbound_unsent_of(&self, reason: &str, kind: &str) -> u64 {
        self.inner.rows.outbound_unsent.get(&[reason, kind])
    }

    /// Count one leg not dialled because its INVITE would pass `past`, for
    /// `b2bua_legs_not_dialled_total{reason}`, `reason` its label.
    pub fn record_leg_not_dialled(&self, past: PastBound) {
        self.inner.rows.legs_not_dialled.add(&[past.label()], 1);
    }

    /// The legs not dialled because their INVITE would pass `past`.
    pub fn legs_not_dialled_of(&self, past: PastBound) -> u64 {
        self.inner.rows.legs_not_dialled.get(&[past.label()])
    }

    /// Count one message carrying a session description past `past`, for
    /// `b2bua_descriptions_past_bound_total{bound}`, `bound` its label.
    pub fn record_description_past_bound(&self, past: PastDescription) {
        self.inner.rows.descriptions_past_bound.add(&[past.label()], 1);
    }

    /// The messages that carried a session description past `past`.
    pub fn descriptions_past_bound_of(&self, past: PastDescription) -> u64 {
        self.inner.rows.descriptions_past_bound.get(&[past.label()])
    }

    /// Count one wire message naming no call that drew no answer, for
    /// `b2bua_unroutable_dropped_total{kind}`: `kind` is `ACK` or a response's
    /// status class (`1xx`…`6xx`).
    pub fn record_unroutable_dropped(&self, kind: &str) {
        self.inner.rows.unroutable_dropped.add(&[kind], 1);
    }

    /// Wire messages naming no call that drew no answer, every kind.
    pub fn unroutable_dropped_total(&self) -> u64 {
        self.inner.rows.unroutable_dropped.sum()
    }

    /// Wire messages naming no call that drew no answer, of one `kind`.
    pub fn unroutable_dropped_of(&self, kind: &str) -> u64 {
        self.inner.rows.unroutable_dropped.get(&[kind])
    }

    /// Count one wire request naming no call that this node answered `code`,
    /// for `b2bua_unroutable_refused_total{method,code}`.
    pub fn record_unroutable_refused(&self, method: &str, code: u16) {
        self.inner.rows.unroutable_refused.add(&[method, &code.to_string()], 1);
    }

    /// Wire requests naming no call answered `code`, of one `method`.
    pub fn unroutable_refused_of(&self, method: &str, code: u16) -> u64 {
        self.inner.rows.unroutable_refused.get(&[method, &code.to_string()])
    }

    /// Wire requests naming no call that this node answered, every kind.
    pub fn unroutable_refused_total(&self) -> u64 {
        self.inner.rows.unroutable_refused.sum()
    }

    /// Count one of this node's own events that named no call, for
    /// `b2bua_unroutable_internal_total{event,method}`; `method` is the timed-out
    /// request's, empty for an event that carries none.
    pub fn record_unroutable_internal(&self, event: &str, method: &str) {
        self.inner.rows.unroutable_internal.add(&[event, method], 1);
    }

    /// This node's own events that named no call, of one `event` and `method`.
    pub fn unroutable_internal_of(&self, event: &str, method: &str) -> u64 {
        self.inner.rows.unroutable_internal.get(&[event, method])
    }

    /// This node's own events that named no call, every kind.
    pub fn unroutable_internal_total(&self) -> u64 {
        self.inner.rows.unroutable_internal.sum()
    }
}
