//! What the media rules charge to the system under test of what it sent the
//! parties of a call, by how much audio it is: audio none of them sent, one's
//! own sent back to it, altered or across the call's ports, from a port no
//! description states, on a direction its listener closed, or past the hang-up.
//! No verdict of a cell reads it.
//!
//! The rules take a copy out of an element for its sender's packet, whose hop
//! alone they hold to the call's directions and end. What the system sends is
//! held to them here, as a party's own.

use std::collections::{BTreeMap, BTreeSet};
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

/// What the system did wrong toward one party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Charged {
    pub leg: String,
    /// The packets of its misdeeds, one of several kinds counted once.
    pub packets: u64,
    /// The audio those packets hold.
    pub audio_ms: u64,
    pub misdeeds: Vec<Misdeed>,
}

/// One way it did wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Misdeed {
    pub kind: Kind,
    pub packets: u64,
    /// The first of them, in a few words.
    pub first: String,
}

/// The stamps of the packets charged to the system by kind, and the first
/// fact of each kind.
type Seen = BTreeMap<Kind, (BTreeSet<u64>, String)>;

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
    let relayed = relayed.findings().iter().filter(|f| AS_AN_ELEMENT.contains(&f.kind));
    let sent = sent.findings().iter().filter(|f| AS_AN_END.contains(&f.kind));
    let mut seen: BTreeMap<String, (u16, Seen)> = BTreeMap::new();
    for finding in relayed.chain(sent) {
        let Some(run) = toward(finding, runs) else { continue };
        let of_leg = seen.entry(run.plan.leg.clone());
        let (_, kinds) = of_leg.or_insert_with(|| (run.plan.ptime_ms(), Seen::new()));
        let one = kinds.entry(finding.kind);
        let (stamps, _) = one.or_insert_with(|| (BTreeSet::new(), finding.fact.clone()));
        stamps.extend(&finding.stamps);
    }
    seen.into_iter().map(|(leg, (ptime_ms, kinds))| summed(leg, ptime_ms, kinds)).collect()
}

fn summed(leg: String, ptime_ms: u16, kinds: Seen) -> Charged {
    let count = |stamps: &BTreeSet<u64>| u64::try_from(stamps.len()).unwrap_or(u64::MAX);
    let all: BTreeSet<u64> = kinds.values().flat_map(|(stamps, _)| stamps).copied().collect();
    let packets = count(&all);
    let one = |(kind, (stamps, first))| Misdeed { kind, packets: count(&stamps), first };
    let misdeeds = kinds.into_iter().map(one).collect();
    Charged { leg, packets, audio_ms: packets.saturating_mul(u64::from(ptime_ms)), misdeeds }
}

/// The leg of `runs` whose party `finding`, which charges the system, is about.
fn toward<'r>(finding: &Finding, runs: &'r [LegRun]) -> Option<&'r LegRun> {
    let bound = |at: SocketAddr| runs.iter().any(|run| run.bound_at().contains(&at));
    let system = finding.charged();
    let party = if system == finding.to { finding.from } else { finding.to };
    let hears = |run: &&LegRun| run.hears_at(None).iter().any(|(_, at)| *at == party);
    runs.iter().find(hears).filter(|_| !bound(system))
}
