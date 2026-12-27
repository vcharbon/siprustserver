//! What the media rules charge to the system under test of what it sent the
//! parties of a call, by how much audio it is: audio none of them sent, one's
//! own sent back to it, altered or across the call's ports, from a port no
//! description states, on a direction its listener closed, or past the hang-up.
//! No verdict of a cell reads it.
//!
//! The rules take a copy out of an element for its sender's packet, whose hop
//! alone they hold to the call's directions and end. What the system sends is
//! held to them here, as a party's own.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use pivot_schema::PivotV3;
use rtp_rules::{Elements, Finding, Formats, Kind, Signalling, Tolerance};
use rtp_trace::MediaTrace;

use super::director::LegRun;
use super::report::{checked, elements};

/// The kinds read of the system as an element.
const AS_AN_ELEMENT: [Kind; 7] = [
    Kind::PassThroughInvented,
    Kind::PassThroughAltered,
    Kind::PassThroughEchoed,
    Kind::PassThroughCrossed,
    Kind::PassThroughShared,
    Kind::AddressUnstated,
    Kind::AddressUnpaired,
];

/// The kinds read of it as an end of each session.
const AS_AN_END: [Kind; 2] = [Kind::DirectionClosed, Kind::AfterEnd];

/// What the system did wrong toward one party in one way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Charged {
    pub leg: String,
    /// The kind's name within its rule.
    pub kind: &'static str,
    pub packets: u64,
    /// The audio those packets hold.
    pub audio_ms: u64,
    /// The first of them, in a few words.
    pub first: String,
}

/// What the rules charge to the system toward each leg of `runs` off `trace`,
/// against what the recorded SIP `negotiated` and `document`'s call.
pub fn charged(
    trace: &MediaTrace,
    runs: &[LegRun],
    negotiated: Option<(Signalling, Formats)>,
    document: &PivotV3,
) -> Vec<Charged> {
    let at_once = Tolerance { grace_ms: 0, ..Tolerance::CAPTURE };
    let relayed = checked(trace, negotiated.clone(), Tolerance::CAPTURE, elements(runs, document));
    let sent = checked(trace, negotiated, at_once, Elements::none());
    let of = |finding: &&Finding| AS_AN_ELEMENT.contains(&finding.kind);
    let relayed = relayed.findings().iter().filter(of);
    let sent = sent.findings().iter().filter(|finding| AS_AN_END.contains(&finding.kind));
    let mut charged: BTreeMap<(String, Kind), Charged> = BTreeMap::new();
    for finding in relayed.chain(sent) {
        let Some(run) = toward(finding, runs) else { continue };
        let leg = run.plan.leg.clone();
        let one = charged.entry((leg.clone(), finding.kind)).or_insert_with(|| Charged {
            leg,
            kind: finding.kind.name(),
            packets: 0,
            audio_ms: 0,
            first: finding.fact.clone(),
        });
        one.packets = one.packets.saturating_add(finding.count);
        one.audio_ms = one.packets.saturating_mul(u64::from(run.plan.ptime_ms()));
    }
    charged.into_values().collect()
}

/// The leg of `runs` whose party `finding`, which charges the system, is about.
fn toward<'r>(finding: &Finding, runs: &'r [LegRun]) -> Option<&'r LegRun> {
    let bound = |at: SocketAddr| runs.iter().any(|run| run.bound_at().contains(&at));
    let system = finding.charged();
    let party = if system == finding.to { finding.from } else { finding.to };
    let hears = |run: &&LegRun| run.hears_at(None).iter().any(|(_, at)| *at == party);
    runs.iter().find(hears).filter(|_| !bound(system))
}
