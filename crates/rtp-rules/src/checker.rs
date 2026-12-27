//! The incremental checker: records fed in stamp order, each read once,
//! with the state each rule keeps between packets.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use rtp_trace::{Fate, Flow, MediaRecord, MediaTrace, Packet};

use crate::elements::Elements;
use crate::finding::Findings;
use crate::flow::{Context, FlowState};
use crate::formats::Formats;
use crate::losses::Losses;
use crate::negotiated::Negotiated;
use crate::pass_through::PassThrough;
use crate::path::Paths;
use crate::report::Report;
use crate::rtcp::Rtcp;
use crate::rule::{Kind, Purpose};
use crate::signalling::Signalling;
use crate::tolerance::Tolerance;

/// What a check is run with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub purpose: Purpose,
    pub tolerance: Tolerance,
    /// How payload types are read: clock rates and telephone events.
    pub formats: Formats,
    /// What the signalling negotiated; `None` runs no rule against it, as
    /// for a trace whose signalling is not known.
    pub signalling: Option<Signalling>,
    /// The elements that do not touch RTP, each packet out of one checked
    /// against the packets in; none runs no such check.
    pub elements: Elements,
}

impl Options {
    /// Asserting a test on the paused clock: exact instants, the static
    /// payload types, no signalling, no element.
    pub fn assert_exact() -> Self {
        Self {
            purpose: Purpose::Assert,
            tolerance: Tolerance::EXACT,
            formats: Formats::rfc3551(),
            signalling: None,
            elements: Elements::none(),
        }
    }

    /// Screening a capture: the capture's tolerance, the static payload
    /// types, no signalling, no element.
    pub fn screen_capture() -> Self {
        Self {
            purpose: Purpose::Screen,
            tolerance: Tolerance::CAPTURE,
            formats: Formats::rfc3551(),
            signalling: None,
            elements: Elements::none(),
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
    negotiated: Option<Negotiated>,
    pass_through: Option<PassThrough>,
}

impl Checker {
    /// The signalling of `options`, when given, is known whole before the
    /// first record: a capture reader reads the capture's SIP first.
    pub fn new(mut options: Options) -> Self {
        let findings = Findings::new(options.purpose);
        let stated_rtcp = options.signalling.as_ref().map(stated_rtcp).unwrap_or_default();
        let grace_ms = options.tolerance.grace_ms;
        let negotiated = options.signalling.take().map(|s| Negotiated::new(s, grace_ms));
        let elements = std::mem::take(&mut options.elements);
        let delay_ms = options.tolerance.delay_ms;
        let pass_through = (!elements.is_empty()).then(|| PassThrough::new(elements, delay_ms));
        Self {
            pass_through,
            options,
            findings,
            flows: BTreeMap::new(),
            paths: Paths::default(),
            rtcp: Rtcp::new(stated_rtcp),
            losses: Losses::default(),
            negotiated,
        }
    }

    /// The trace's next record, at a stamp after the last one fed. An
    /// element's faithful copy of a packet in raises none of the facts that
    /// packet raised: the element did nothing (ADR-0082 §7). Nor does it a
    /// step or a gap its sender made, that shows on the copy alone because
    /// the element withheld the packets before it.
    pub fn feed(&mut self, record: &MediaRecord) {
        let original = match &mut self.pass_through {
            Some(pass_through) => pass_through.leaving(record, &mut self.findings),
            None => None,
        };
        let sent_ms = original.as_ref().map(|original| original.sent_ms);
        let inherited = original.map(|original| original.raised).unwrap_or_default();
        self.findings.begin(record.stamp, inherited);
        let entitled = self.judge(record, sent_ms);
        self.granted_once(record);
        let raised = self.findings.end();
        let negotiated = &self.negotiated;
        if let Some(pass_through) = &mut self.pass_through {
            let mut withheld = false;
            pass_through.judged(record, raised, |ready_ms, pair| {
                let Some(negotiated) = negotiated.as_ref() else { return false };
                let owed = entitled && negotiated.owes(record.from, record.to, pair, ready_ms);
                withheld = !owed && negotiated.withholds(record.to, pair, ready_ms);
                owed
            });
            if let (true, Packet::Rtp(rtp)) = (withheld, &record.seen.packet) {
                self.losses.record(rtp.ssrc, rtp.seq);
            }
        }
    }

    /// Rule 11 against the signalling on `record`, sent to an element's
    /// port: no two live sessions state the port at once.
    fn granted_once(&mut self, record: &MediaRecord) {
        let (Some(negotiated), Some(pass_through)) = (&self.negotiated, &self.pass_through) else {
            return;
        };
        let port = record.to;
        if pass_through.is_port(port) && negotiated.shared(port, record.at_ms) {
            self.findings.note(Kind::PassThroughShared, record, || {
                format!("{port} is stated at once by two live sessions")
            });
        }
    }

    /// The rules but rule 11 on `record`; whether it passed the rules
    /// against the signalling, which an element owes it forwarding by. A
    /// faithful copy's packet in was sent at `sent_ms`.
    fn judge(&mut self, record: &MediaRecord, sent_ms: Option<u64>) -> bool {
        let copy = self.pass_through.as_ref().is_some_and(|p| p.is_port(record.from));
        let entitled = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.feed(record, record.seen.rtp(), copy, &mut self.findings));
        match &record.seen.packet {
            Packet::Rtp(rtp) => {
                let flow = rtp_trace::Flow { from: record.from, to: record.to, ssrc: rtp.ssrc };
                let measures = self.options.purpose == Purpose::Measure;
                let cx = Context {
                    formats: &self.options.formats,
                    tolerance: self.options.tolerance,
                    losses: &self.losses,
                    held: self.pass_through.as_ref().filter(|_| measures),
                    sent_ms,
                };
                let state = self.flows.entry(flow).or_insert_with(|| FlowState::starting(rtp));
                state.feed(record, rtp, &cx, &mut self.findings);
                let into = self.pass_through.as_ref().is_some_and(|p| p.is_port(record.to));
                if let Some(skipped) = state.skipped().filter(|_| into) {
                    self.losses.record_after(rtp.ssrc, skipped);
                }
                self.paths.feed(record, rtp, self.options.tolerance, &mut self.findings);
                self.rtcp.rtp(record, rtp);
                if matches!(record.fate, Fate::Lost | Fate::Refused | Fate::Released) {
                    self.losses.record(rtp.ssrc, rtp.seq);
                }
            }
            Packet::Rtcp(rtcp) => self.rtcp.rtcp(record, rtcp, &mut self.findings),
            Packet::Unreadable { .. } => {}
        }
        entitled
    }

    /// The end of the trace: what the rules judge once every record is in.
    pub fn finish(mut self) -> Report {
        for (flow, state) in &mut self.flows {
            state.close(flow, &mut self.findings);
        }
        self.rtcp.close(&mut self.findings);
        let (forwarding, kept) = match &mut self.pass_through {
            Some(pass_through) => {
                pass_through.close(&mut self.findings);
                (pass_through.hops(), pass_through.kept())
            }
            None => (Vec::new(), Vec::new()),
        };
        let packets = self.flows.iter().map(|(flow, state)| (*flow, state.packets())).collect();
        let packet_times =
            self.flows.iter().filter_map(|(flow, state)| Some((*flow, state.packet_time()?)));
        let flows = (packets, packet_times.collect());
        Report::new(self.findings.into_vec(), flows, (forwarding, kept))
    }
}

/// Each RTCP address `signalling`'s descriptions state, with the RTP
/// address each pairs it with.
fn stated_rtcp(signalling: &Signalling) -> BTreeMap<SocketAddr, SocketAddr> {
    let descriptions = signalling.sessions.iter().flat_map(|s| s.descriptions());
    descriptions.filter_map(|d| Some((d.rtcp?, d.rtp?))).collect()
}

/// The rules over every record of `trace`.
pub fn check(trace: &MediaTrace, options: Options) -> Report {
    let mut checker = Checker::new(options);
    for record in trace.records() {
        checker.feed(record);
    }
    checker.finish()
}
