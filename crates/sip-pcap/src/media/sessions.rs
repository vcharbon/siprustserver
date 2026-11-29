//! What a call's SIP negotiated for its media, as the media rules read it:
//! one session per hop of its legs that states descriptions of its own, all
//! of that hop's messages read into it by `media-signalling`. A hop that
//! is a copy of the hop before it on the chain (a proxy's, the same dialog
//! stating the same addresses) is no session of its own: a description
//! belongs to its dialog's ends, not to each hop that carried it.

use std::collections::BTreeSet;

use media_signalling::{Message, Reading};
use rtp_rules::{Formats, Instants, Signalling};

use super::chain::{step, Link, Step};
use super::statement::Statement;
use crate::flow::{CallGroup, FlowLeg, HopId, LegId};

/// The sessions of `group`'s legs and the formats their descriptions
/// bind; `None` when no message of them carries a description. A message
/// is known at its capture instant: a capture sees no delivery.
pub(super) fn negotiated(
    legs: &[FlowLeg],
    group: &CallGroup,
    statements: &[Statement],
    chain: &[Link],
) -> Option<(Signalling, Formats)> {
    let copies: BTreeSet<(LegId, HopId)> = chain
        .iter()
        .zip(chain.iter().skip(1))
        .filter(|(near, far)| step(statements, near, far) == Step::Copy)
        .map(|(_, far)| (far.leg, far.hop))
        .collect();
    let mut reading: Reading<(LegId, HopId)> = Reading::new();
    for &leg in &group.legs {
        let Some(flow_leg) = legs.get(leg) else { continue };
        for m in flow_leg.msgs.iter().filter(|m| !m.retx) {
            if copies.contains(&(leg, m.hop)) {
                continue;
            }
            let at = Instants { sent_ms: m.ts_us / 1_000, delivered_ms: None };
            reading.feed((leg, m.hop), &Message { raw: m.raw(), at });
        }
    }
    reading.finish()
}
