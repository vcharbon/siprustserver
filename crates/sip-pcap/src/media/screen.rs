//! The media rules in their screening use over one call's media: the
//! call's trace checked within a capture's tolerance, against what its SIP
//! negotiated and through the elements its descriptions show relaying the
//! media; a verdict per stream, and what the capture let it judge.

use std::collections::{BTreeMap, BTreeSet};

use rtp_rules::{check, Finding, Fitness, Kind, Level, Options};
use rtp_trace::Flow;

use super::call::CallMedia;
use super::chain::{chain, HopKey};
use super::{pairs, sessions, CaptureMedia};
use crate::flow::{CallGroup, FlowLeg};

/// The media rules' verdict on one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamScreening {
    pub fitness: Fitness,
    /// Per kind, the occurrences on the stream: on its RTP, and on the RTCP
    /// its SSRC sends from its source's host.
    pub counts: BTreeMap<Kind, u64>,
    /// Whether the pass-through rule judged it: a pair of an element's
    /// ports in force while it lasts names its source or its destination.
    /// Where the descriptions show no element relaying it then, none is
    /// derived and the rule is not applied.
    pub pass_through: bool,
    /// Whether the capture misses the opening of the hop whose description
    /// it is attached to: no initial INVITE seen there. Its packets before
    /// the first exchange the capture shows answered there are not judged
    /// against the signalling.
    pub start_unseen: bool,
}

/// How much of a call's negotiation of its media the capture shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Signalled {
    /// No message of the call carries a description: no rule against the
    /// signalling ran.
    #[default]
    None,
    /// Every hop that negotiated, from its initial INVITE on.
    Read,
    /// A hop that negotiated without its initial INVITE in the capture:
    /// the rules against the signalling ran on what the capture shows.
    StartUnseen,
}

/// The media rules' verdict on one call's media.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallScreening {
    /// One per stream of the [`CallMedia`] screened, in its order.
    pub streams: Vec<StreamScreening>,
    /// Per kind, the occurrences on no stream: an unreadable datagram, or
    /// RTCP of an SSRC that sent no RTP in the call.
    pub elsewhere: BTreeMap<Kind, u64>,
    pub signalled: Signalled,
}

impl CaptureMedia {
    /// The media rules over `call`, the media of `group`, whose legs are
    /// among `legs` (ADR-0074 §6).
    pub fn screen(&self, legs: &[FlowLeg], group: &CallGroup, call: &CallMedia) -> CallScreening {
        let links = chain(legs, group);
        let mut options = Options::screen_capture();
        let mut signalled = Signalled::None;
        if let Some(hops) = sessions::read(legs, group) {
            let signalling = hops.signalling(&links);
            signalled = if signalling.sessions.iter().any(|s| s.opening_unseen) {
                Signalled::StartUnseen
            } else {
                Signalled::Read
            };
            options.elements = pairs::elements(&hops, &links);
            options.signalling = Some(signalling);
            options.formats = hops.formats;
        }
        let on_chain: BTreeSet<HopKey> = links.iter().map(|l| l.key()).collect();
        let mut streams: Vec<StreamScreening> = call
            .streams
            .iter()
            .map(|s| {
                let ms = |stamp| self.at_us(stamp).unwrap_or_default() / 1_000;
                let (first_ms, last_ms) = (ms(s.view.first_stamp), ms(s.view.last_stamp));
                let paired = |port| options.elements.is_paired_within(port, first_ms, last_ms);
                let attached = self.statements().get(s.attachment.statement);
                StreamScreening {
                    fitness: Fitness::Fit,
                    counts: BTreeMap::new(),
                    pass_through: paired(s.view.flow.from) || paired(s.view.flow.to),
                    start_unseen: attached.is_some_and(|st| !on_chain.contains(&(st.leg, st.hop))),
                }
            })
            .collect();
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
