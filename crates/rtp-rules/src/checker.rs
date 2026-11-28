//! The incremental checker: records fed in stamp order, each read once,
//! with the state each rule keeps between packets.

use std::collections::BTreeMap;

use rtp_trace::{Fate, Flow, MediaRecord, MediaTrace, Packet};

use crate::finding::Findings;
use crate::flow::{Context, FlowState, Losses};
use crate::formats::Formats;
use crate::path::Paths;
use crate::report::Report;
use crate::rtcp::Rtcp;
use crate::rule::Purpose;
use crate::tolerance::Tolerance;

/// What a check is run with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub purpose: Purpose,
    pub tolerance: Tolerance,
    /// How payload types are read: clock rates and telephone events.
    pub formats: Formats,
}

impl Options {
    /// Asserting a test on the paused clock: exact instants, the static
    /// payload types.
    pub fn assert_exact() -> Self {
        Self { purpose: Purpose::Assert, tolerance: Tolerance::EXACT, formats: Formats::rfc3551() }
    }

    /// Screening a capture: the capture's tolerance, the static payload
    /// types.
    pub fn screen_capture() -> Self {
        Self {
            purpose: Purpose::Screen,
            tolerance: Tolerance::CAPTURE,
            formats: Formats::rfc3551(),
        }
    }
}

/// The rules over a trace fed one record at a time, in stamp order. Its
/// state is per flow and per path: a record is read once, and no flow is
/// scanned again.
#[derive(Debug, Clone)]
pub struct Checker {
    options: Options,
    findings: Findings,
    flows: BTreeMap<Flow, FlowState>,
    paths: Paths,
    rtcp: Rtcp,
    losses: Losses,
}

impl Checker {
    pub fn new(options: Options) -> Self {
        let findings = Findings::new(options.purpose);
        Self {
            options,
            findings,
            flows: BTreeMap::new(),
            paths: Paths::default(),
            rtcp: Rtcp::default(),
            losses: Losses::new(),
        }
    }

    /// The trace's next record, at a stamp after the last one fed.
    pub fn feed(&mut self, record: &MediaRecord) {
        match &record.seen.packet {
            Packet::Rtp(rtp) => {
                let flow = rtp_trace::Flow { from: record.from, to: record.to, ssrc: rtp.ssrc };
                let cx = Context {
                    formats: &self.options.formats,
                    tolerance: self.options.tolerance,
                    losses: &self.losses,
                };
                let state = self.flows.entry(flow).or_insert_with(|| FlowState::starting(rtp));
                state.feed(record, rtp, &cx, &mut self.findings);
                self.paths.feed(record, rtp, &mut self.findings);
                self.rtcp.rtp(record, rtp);
                if matches!(record.fate, Fate::Lost | Fate::Refused) {
                    self.losses.insert((rtp.ssrc, rtp.seq.get()));
                }
            }
            Packet::Rtcp(rtcp) => self.rtcp.rtcp(record, rtcp, &mut self.findings),
            Packet::Unreadable { .. } => {}
        }
    }

    /// The end of the trace: what the rules judge once every record is in.
    pub fn finish(mut self) -> Report {
        for (flow, state) in &mut self.flows {
            state.close(flow, &mut self.findings);
        }
        self.rtcp.close(&mut self.findings);
        let packets = self.flows.iter().map(|(flow, state)| (*flow, state.packets())).collect();
        Report::new(self.findings.into_vec(), packets)
    }
}

/// The rules over every record of `trace`.
pub fn check(trace: &MediaTrace, options: Options) -> Report {
    let mut checker = Checker::new(options);
    for record in trace.records() {
        checker.feed(record);
    }
    checker.finish()
}
