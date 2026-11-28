//! The media records of one run or one capture, in stamp order, indexed by
//! flow.

use std::collections::BTreeMap;

use crate::record::{Flow, MediaRecord};
use crate::stream::{streams, StreamOptions, StreamView};

/// The media records of a trace in stamp order, with the positions of each
/// flow's records, so a query by flow reads that flow's records alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MediaTrace {
    records: Vec<MediaRecord>,
    by_flow: BTreeMap<Flow, Vec<usize>>,
}

impl MediaTrace {
    /// The trace of `records`, put in stamp order; records of one stamp
    /// keep their order.
    pub fn new(mut records: Vec<MediaRecord>) -> Self {
        records.sort_by_key(|r| r.stamp);
        let mut by_flow: BTreeMap<Flow, Vec<usize>> = BTreeMap::new();
        for (i, record) in records.iter().enumerate() {
            if let Some(flow) = record.flow() {
                by_flow.entry(flow).or_default().push(i);
            }
        }
        Self { records, by_flow }
    }

    /// Every record, in stamp order.
    pub fn records(&self) -> &[MediaRecord] {
        &self.records
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The flows of the trace, ordered by source, destination and SSRC.
    pub fn flows(&self) -> impl Iterator<Item = &Flow> {
        self.by_flow.keys()
    }

    /// The records of `flow`, in stamp order: its RTP packets and the RTCP
    /// compounds whose sender is its SSRC.
    pub fn flow(&self, flow: &Flow) -> impl Iterator<Item = &MediaRecord> {
        self.by_flow.get(flow).into_iter().flatten().filter_map(|i| self.records.get(*i))
    }

    /// The records sent from `at_ms - before_ms` to `at_ms + after_ms`, both
    /// included, in stamp order: the packets around an instant.
    pub fn around(
        &self,
        at_ms: u64,
        before_ms: u64,
        after_ms: u64,
    ) -> impl Iterator<Item = &MediaRecord> {
        let (from, to) = (at_ms.saturating_sub(before_ms), at_ms.saturating_add(after_ms));
        self.records.iter().filter(move |r| (from..=to).contains(&r.at_ms))
    }

    /// The stream view of each RTP flow, ordered by the stamp of its first
    /// packet.
    pub fn streams(&self, options: &StreamOptions) -> Vec<StreamView> {
        streams(self, options)
    }
}
