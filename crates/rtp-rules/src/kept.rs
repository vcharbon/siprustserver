//! What became of the packets one flow brought to an element, in the order
//! they reached it, as the measure reads it (ADR-0072 §11): the packets the
//! element owed and kept before the first it forwarded, a cut at the start;
//! those after it, a loss in the middle; what reached it from the first it
//! forwarded on; and the longest run of packets it kept with none forwarded
//! between them. A packet it did not owe and kept counts in none.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;

use rtp_wire::Ssrc;

/// One flow into an element: the sender's address, the element's port it
/// reached, and the source the packets name.
pub type FlowIn = (SocketAddr, SocketAddr, Option<Ssrc>);

/// The measure's figures of one flow into an element, in packets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Kept {
    /// Owed and kept before the first packet the element forwarded, or all
    /// owed and kept when it forwarded none.
    pub at_start: u64,
    /// Owed and kept after the first packet the element forwarded.
    pub in_middle: u64,
    /// From the first packet the element forwarded on, those it forwarded
    /// and those it owed and kept: what was owed past the cut.
    pub past_start: u64,
    /// The longest run of `in_middle`'s packets with none forwarded
    /// between them.
    pub longest: u64,
}

/// A flow into an element and its figures.
pub type KeptFlow = (FlowIn, Kept);

/// What became of a packet that reached an element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// It waits for its copy out.
    Waiting,
    Forwarded,
    /// The element owed it and never forwarded it.
    Kept,
    /// The element owed it nothing and never forwarded it.
    Dropped,
}

/// One flow's packets in the order they reached the element: those whose
/// fate is not known yet from the first such on, the figures of those
/// before.
#[derive(Debug, Clone, Default)]
struct Order {
    pending: VecDeque<Outcome>,
    first: u64,
    forwarded: bool,
    run: u64,
    kept: Kept,
}

impl Order {
    /// The packet next in order ended as `outcome`.
    fn fold(&mut self, outcome: Outcome) {
        let kept = &mut self.kept;
        match (outcome, self.forwarded) {
            (Outcome::Forwarded, _) => {
                self.forwarded = true;
                self.run = 0;
                kept.past_start = kept.past_start.saturating_add(1);
            }
            (Outcome::Kept, false) => kept.at_start = kept.at_start.saturating_add(1),
            (Outcome::Kept, true) => {
                kept.in_middle = kept.in_middle.saturating_add(1);
                kept.past_start = kept.past_start.saturating_add(1);
                self.run = self.run.saturating_add(1);
                kept.longest = kept.longest.max(self.run);
            }
            (Outcome::Waiting | Outcome::Dropped, _) => {}
        }
    }
}

/// Every flow into an element, each in the order its packets reached it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Orders {
    by_flow: BTreeMap<FlowIn, Order>,
}

impl Orders {
    /// A packet of `flow` reached the element: its place in the flow's
    /// order.
    pub(crate) fn arrived(&mut self, flow: FlowIn) -> u64 {
        let order = self.by_flow.entry(flow).or_default();
        let waiting = u64::try_from(order.pending.len()).unwrap_or(u64::MAX);
        order.pending.push_back(Outcome::Waiting);
        order.first.saturating_add(waiting)
    }

    /// The packet at `place` of `flow` ended as `outcome`: every packet in
    /// front of the first still waiting is folded into the flow's figures.
    pub(crate) fn ended(&mut self, flow: FlowIn, place: u64, outcome: Outcome) {
        let Some(order) = self.by_flow.get_mut(&flow) else { return };
        let index = place.checked_sub(order.first).and_then(|i| usize::try_from(i).ok());
        if let Some(slot) = index.and_then(|i| order.pending.get_mut(i)) {
            *slot = outcome;
        }
        let known = order.pending.iter().take_while(|o| **o != Outcome::Waiting).count();
        let done: Vec<Outcome> = order.pending.drain(..known).collect();
        order.first = order.first.saturating_add(u64::try_from(known).unwrap_or(u64::MAX));
        for outcome in done {
            order.fold(outcome);
        }
    }

    /// The figures of each flow whose element kept a packet it owed, by
    /// flow.
    pub(crate) fn flows(&self) -> Vec<KeptFlow> {
        let kept = self.by_flow.iter().map(|(flow, order)| (*flow, order.kept));
        kept.filter(|(_, k)| k.at_start > 0 || k.in_middle > 0).collect()
    }
}
