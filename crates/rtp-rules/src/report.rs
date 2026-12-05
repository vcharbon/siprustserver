//! What a check found, read for each use: the findings that fail a test,
//! and each stream's fitness to replay.

use std::collections::BTreeMap;
use std::time::Duration;

use rtp_trace::Flow;

use crate::finding::Finding;
use crate::kept::KeptFlow;
use crate::pass_through::Hop;
use crate::rule::{Kind, Level};

/// Whether a stream of a capture is fit to replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fitness {
    /// No finding.
    Fit,
    /// Advisory findings only.
    FitWithNotes,
    /// A gating finding.
    Unfit,
}

/// One RTP flow's screening: its packets, its fitness, and the count of
/// each kind of finding on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screened {
    pub flow: Flow,
    pub packets: u64,
    pub fitness: Fitness,
    /// Per kind, the occurrences on the flow.
    pub counts: BTreeMap<Kind, u64>,
}

/// The findings of a check, in the order of their first occurrence, and
/// the packets of each RTP flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    findings: Vec<Finding>,
    packets: BTreeMap<Flow, u64>,
    packet_times: BTreeMap<Flow, Duration>,
    forwarding: Vec<Hop>,
    kept: Vec<KeptFlow>,
}

impl Report {
    pub(crate) fn new(
        mut findings: Vec<Finding>,
        (packets, packet_times): (BTreeMap<Flow, u64>, BTreeMap<Flow, Duration>),
        (forwarding, kept): (Vec<Hop>, Vec<KeptFlow>),
    ) -> Self {
        findings.sort_by_key(|f| (f.stamp, f.kind));
        Self { findings, packets, packet_times, forwarding, kept }
    }

    /// The audio packet time of `flow`: the timestamp step at their clock
    /// rate that most of its pairs of audio packets numbered in a row state,
    /// a pair opening a talkspurt left out; `None` for a flow that sent no
    /// such pair.
    pub fn packet_time(&self, flow: &Flow) -> Option<Duration> {
        self.packet_times.get(flow).copied()
    }

    /// The measure's figures of each flow into an element whose element
    /// kept a packet it owed (ADR-0079 §11), ordered by flow.
    pub fn kept(&self) -> &[KeptFlow] {
        &self.kept
    }

    /// What became of the packets sent to each element that does not touch
    /// RTP, per hop in (the sender's address, the element's), ordered by
    /// hop.
    pub fn forwarding(&self) -> &[Hop] {
        &self.forwarding
    }

    /// Every finding, advisory ones included.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// The findings that fail a test.
    pub fn failing(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.gates())
    }

    /// Each RTP flow's screening, ordered by flow.
    pub fn screen(&self) -> Vec<Screened> {
        self.packets
            .iter()
            .map(|(flow, packets)| {
                let mut counts: BTreeMap<Kind, u64> = BTreeMap::new();
                let mut fitness = Fitness::Fit;
                for f in self.findings.iter().filter(|f| on(f, flow)) {
                    let n = counts.entry(f.kind).or_default();
                    *n = n.saturating_add(f.count);
                    let of =
                        if f.level == Level::Gate { Fitness::Unfit } else { Fitness::FitWithNotes };
                    fitness = fitness.max(of);
                }
                Screened { flow: *flow, packets: *packets, fitness, counts }
            })
            .collect()
    }
}

/// Whether `finding` is about a packet of `flow`.
fn on(finding: &Finding, flow: &Flow) -> bool {
    finding.from == flow.from && finding.to == flow.to && finding.ssrc == Some(flow.ssrc)
}
