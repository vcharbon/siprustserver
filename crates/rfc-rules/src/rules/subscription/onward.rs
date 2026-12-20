//! The NOTIFYs an endpoint took and sent onward, read so a NOTIFY it sent can
//! be told relayed from its own: the relay mark of the family's
//! emitter-charged rules.
//!
//! An endpoint that took a NOTIFY and passed it on, as a proxy or a B2BUA
//! relaying a subscription does, carries the offence its sender wrote: that
//! offence is judged where the sender sent it. The two copies are tied by
//! their content alone, the rows the rule judges: the copy taken must have
//! reached the endpoint no later than it sent its own, on another Call-ID (a
//! B2BUA's other leg), or on this one from a party other than the one it now
//! sends to (a proxy's other side). A NOTIFY the endpoint writes on its own
//! account with the same rows as one it took is not told apart.

use sip_message::sniff;

use crate::wire::Msg;

use super::super::correlation::Parties;

/// The NOTIFYs of a view, with the parties that sent and took them.
pub(super) struct Onward<'m> {
    msgs: &'m [Msg],
    parties: Parties<'m>,
}

impl<'m> Onward<'m> {
    pub(super) fn of(msgs: &'m [Msg]) -> Self {
        Onward { msgs, parties: Parties::of(msgs) }
    }

    /// Whether the NOTIFY at `at` carries onward one its emitter took whose
    /// `rows` (header names, compact spellings included) read the same, and
    /// whose body is the same where `with_body` asks.
    pub(super) fn relays(&self, at: usize, rows: &[&str], with_body: bool) -> bool {
        let Some(sent) = self.msgs.get(at) else { return false };
        let Some(sent_head) = sent.head.as_deref() else { return false };
        let emitter = self.parties.held_on(&sent.call_id, &sent.src);
        self.msgs.iter().enumerate().any(|(i, took)| {
            i != at
                && took.is_request("NOTIFY")
                && took.at_us <= sent.at_us
                && emitter.iter().any(|ep| self.parties.same(&took.call_id, &took.dst, ep))
                && (took.call_id != sent.call_id
                    || !self.parties.same(&sent.call_id, &took.src, &sent.dst))
                && took.head.as_deref().is_some_and(|head| {
                    rows.iter().all(|row| {
                        sniff::header_values(head, row) == sniff::header_values(sent_head, row)
                    })
                })
                && (!with_body || took.body.is_some() && took.body == sent.body)
        })
    }
}
