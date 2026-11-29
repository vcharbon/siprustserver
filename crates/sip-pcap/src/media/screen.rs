//! The media rules in their screening use over one call's media: the
//! call's trace checked within a capture's tolerance, against what its SIP
//! negotiated and through the elements its descriptions show relaying the
//! media; a verdict per stream.

use std::collections::BTreeMap;

use rtp_rules::{check, Finding, Fitness, Kind, Level, Options};
use rtp_trace::Flow;

use super::call::CallMedia;
use super::chain::{chain, elements};
use super::sessions::negotiated;
use super::CaptureMedia;
use crate::flow::{CallGroup, FlowLeg};

/// The media rules' verdict on one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamScreening {
    pub fitness: Fitness,
    /// Per kind, the occurrences on the stream: on its RTP, and on the RTCP
    /// its SSRC sends from its source's host.
    pub counts: BTreeMap<Kind, u64>,
    /// Whether the pass-through rule judged it: a pair of an element's
    /// ports names its source or its destination. Where the descriptions
    /// show no element relaying it, none is derived and the rule is not
    /// applied.
    pub pass_through: bool,
}

/// The media rules' verdict on one call's media.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallScreening {
    /// One per stream of the [`CallMedia`] screened, in its order.
    pub streams: Vec<StreamScreening>,
    /// Per kind, the occurrences on no stream: an unreadable datagram, or
    /// RTCP of an SSRC that sent no RTP in the call.
    pub elsewhere: BTreeMap<Kind, u64>,
    /// Whether the call's SIP negotiated its media, so the rules against
    /// the signalling ran.
    pub signalled: bool,
}

impl CaptureMedia {
    /// The media rules over `call`, the media of `group`, whose legs are
    /// among `legs` (ADR-0074 §6).
    pub fn screen(&self, legs: &[FlowLeg], group: &CallGroup, call: &CallMedia) -> CallScreening {
        let statements = self.statements();
        let links = chain(legs, group);
        let elements = elements(statements, &links);
        let negotiated = negotiated(legs, group, statements, &links);
        let signalled = negotiated.is_some();
        let mut options = Options::screen_capture();
        if let Some((signalling, formats)) = negotiated {
            options.signalling = Some(signalling);
            options.formats = formats;
        }
        let mut streams: Vec<StreamScreening> = call
            .streams
            .iter()
            .map(|s| StreamScreening {
                fitness: Fitness::Fit,
                counts: BTreeMap::new(),
                pass_through: elements.is_paired_ever(s.view.flow.from)
                    || elements.is_paired_ever(s.view.flow.to),
            })
            .collect();
        options.elements = elements;
        let report = check(&call.trace, options);
        let flows: Vec<Flow> = call.streams.iter().map(|s| s.view.flow).collect();
        let mut elsewhere: BTreeMap<Kind, u64> = BTreeMap::new();
        for finding in report.findings() {
            let counts = match stream_of(&flows, finding).and_then(|at| streams.get_mut(at)) {
                Some(stream) => {
                    stream.fitness = stream.fitness.max(fitness_of(finding.level));
                    &mut stream.counts
                }
                None => &mut elsewhere,
            };
            let n = counts.entry(finding.kind).or_default();
            *n = n.saturating_add(finding.count);
        }
        CallScreening { streams, elsewhere, signalled }
    }
}

/// The stream of `flows` `finding` is about: the one whose flow is the
/// finding's, else the first whose SSRC it names from its source's host
/// (the stream's RTCP).
fn stream_of(flows: &[Flow], finding: &Finding) -> Option<usize> {
    let ssrc = finding.ssrc?;
    let exact = |f: &Flow| f.from == finding.from && f.to == finding.to && f.ssrc == ssrc;
    let rtcp = |f: &Flow| f.ssrc == ssrc && f.from.ip() == finding.from.ip();
    flows.iter().position(exact).or_else(|| flows.iter().position(rtcp))
}

/// What a finding of `level` makes of a stream's fitness.
fn fitness_of(level: Level) -> Fitness {
    match level {
        Level::Gate => Fitness::Unfit,
        Level::Advisory => Fitness::FitWithNotes,
    }
}
