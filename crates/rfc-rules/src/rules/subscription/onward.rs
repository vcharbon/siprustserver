//! The NOTIFYs an endpoint took and sent onward, read so a NOTIFY it sent can
//! be told relayed from its own: the relay mark of the family's
//! emitter-charged rules.
//!
//! An endpoint that took a NOTIFY and passed it on, as a proxy or a B2BUA
//! relaying a subscription does, carries the offence its sender wrote: that
//! offence is judged where the sender sent it. The two copies are tied by
//! their content: the same Event package and parameters but its `id`, which a
//! relay restates as the CSeq of the REFER on its own dialog (RFC 3515
//! §2.4.6), the same Subscription-State and Content-Type rows, and the same
//! body. The copy taken reached the endpoint no later than it sent
//! its own, on another Call-ID (a B2BUA's other leg), or on this one from a
//! party other than the one it now sends to (a proxy's other side). Each copy
//! taken carries onward one NOTIFY at most, the first that asks; a NOTIFY the
//! endpoint writes on its own account with the content of one it took and has
//! not yet passed on is not told apart.

use std::collections::BTreeSet;

use sip_message::sniff;

use crate::wire::Msg;

use super::super::correlation::Parties;

/// The rows a relayed NOTIFY carries unchanged, past its Event.
const CARRIED: [&str; 2] = ["Subscription-State", "Content-Type"];

/// The Event of `head` as a relay carries it: every part but its `id`, or
/// its rows as written where it does not read.
fn carried_event(head: &[u8]) -> Result<String, Vec<String>> {
    sniff::event(head)
        .map(|event| event.without_param("id").to_string())
        .ok_or_else(|| sniff::header_values(head, "Event"))
}

/// The NOTIFYs of a view, with the parties that sent and took them and the
/// copies taken already paired with one sent onward.
pub(super) struct Onward<'m> {
    msgs: &'m [Msg],
    parties: Parties<'m>,
    paired: BTreeSet<usize>,
}

impl<'m> Onward<'m> {
    pub(super) fn of(msgs: &'m [Msg]) -> Self {
        Onward { msgs, parties: Parties::of(msgs), paired: BTreeSet::new() }
    }

    /// Whether the NOTIFY at `at` carries onward a fresh one its emitter took
    /// and no earlier ask paired: the first such copy is paired with it.
    pub(super) fn relays(&mut self, at: usize) -> bool {
        let Some(sent) = self.msgs.get(at) else { return false };
        let Some(sent_head) = sent.head.as_deref() else { return false };
        let emitter = self.parties.held_on(&sent.call_id, &sent.src);
        let carried = |took: &Msg| {
            took.head.as_deref().is_some_and(|head| {
                carried_event(head) == carried_event(sent_head)
                    && CARRIED.iter().all(|row| {
                        sniff::header_values(head, row) == sniff::header_values(sent_head, row)
                    })
            }) && took.body.is_some()
                && took.body == sent.body
        };
        let pair = self.msgs.iter().enumerate().find(|&(i, took)| {
            i != at
                && !self.paired.contains(&i)
                && !took.repeat
                && took.is_request("NOTIFY")
                && took.at_us <= sent.at_us
                && emitter.iter().any(|ep| self.parties.same(&took.call_id, &took.dst, ep))
                && (took.call_id != sent.call_id
                    || !self.parties.same(&sent.call_id, &took.src, &sent.dst))
                && carried(took)
        });
        pair.is_some_and(|(i, _)| self.paired.insert(i))
    }
}
