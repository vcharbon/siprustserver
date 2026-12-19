//! A quiet call after a change of serving node: the B2BUA's own keepalive
//! OPTIONS (RFC 3261 §11) after a takeover go out only with the call's
//! messages; after the reclaim they keep their schedule again (ADR-0055 §11,
//! the keepalive shift of losing one worker).
//!
//! Axes: sync level `applied`; the primary killed, or killed and restarted,
//! once the caller's ACK left it (the call established and its write
//! applied); the keepalive period [`PERIOD_SEC`]; the call then quiet for
//! [`QUIET`], over three periods and inside the copy lifetime (600 s from the
//! copy's last write); then the caller's INFO; then [`AFTER`], over one
//! period, before her BYE. No timer of the call falls within a second of
//! another.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use callshapes::shapes::default_binder;
use callshapes::{ByeFeed, DwellKnob, Establishment, Script, ShapePlan, Stage, Teardown};
use failover_harness::sweep::{self, Incident, SweepShape, SyncLevel, ALICE, BOB};
use failover_harness::{ClusterRecipe, OwnedLapses, TurnAt, TurnPoint};
use scenario_harness::actor::ActorScenario;
use scenario_harness::realcall::CallEnv;
use sip_message::Method;
use sip_net_testkit::{CaptureIndex, RecordedSipEntry};

/// The B2BUA's keepalive period in these cells, in seconds.
const PERIOD_SEC: i64 = 120;
/// How long the call stays quiet once established: three periods and a half.
const QUIET: Duration = Duration::from_secs(420);
/// How long the call lasts after the INFO: over one period and a half, so
/// her BYE falls 10 s past the uncut run's fifth keepalive.
const AFTER: Duration = Duration::from_secs(190);

/// The caller's ACK: the call's fourth turn on its primary (INVITE, 180,
/// 200, ACK).
const ACK_TURN: usize = 4;

/// An established call, quiet for [`QUIET`], then one INFO from the caller,
/// then her BYE [`AFTER`] it.
struct QuietThenInfo;

impl SweepShape for QuietThenInfo {
    fn id(&self) -> &'static str {
        "quiet-then-info"
    }

    fn recipe(&self) -> ClusterRecipe {
        let mut recipe = ClusterRecipe::routing_to(BOB.parse().expect("bob's address"));
        recipe.tune = std::sync::Arc::new(|config| {
            config.keepalive_interval_sec = PERIOD_SEC;
        });
        recipe
    }

    fn scenario(&self) -> Box<dyn ActorScenario> {
        Box::new(ShapePlan {
            id: "quiet-then-info",
            binder: default_binder(),
            establish: Establishment::Transparent,
            stages: vec![Stage::Script(Script::Info)],
            teardown: Teardown::CallerBye { after: DwellKnob::LongHold, feed: ByeFeed::NoFeed },
            ringing_gate: false,
            stamp_connected: false,
        })
    }

    fn call_env(&self, env: &mut CallEnv<'_>) {
        env.reinvite_gap = QUIET;
        env.long_hold = AFTER;
    }
}

/// One keepalive OPTIONS a worker sent: when, from where, to which party.
#[derive(Debug)]
struct Probe {
    at_ms: u64,
    from: SocketAddr,
    leg: String,
}

/// The B2BUA's keepalive OPTIONS of `entries`, each once, in sending order.
fn probes(entries: &[RecordedSipEntry]) -> Vec<Probe> {
    let capture = CaptureIndex::new(entries.to_vec());
    let mut seen = std::collections::HashSet::new();
    capture
        .iter()
        .filter(|(_, _, m)| m.method() == Some(&Method::Options) && m.to_tag.is_some())
        .filter(|(_, e, _)| e.to.port() == PROXY_PORT)
        .filter(|(_, e, m)| seen.insert((e.from, m.call_id.clone(), m.cseq, m.to_tag.clone())))
        .map(|(_, e, m)| Probe {
            at_ms: e.sent_ms,
            from: e.from,
            leg: m.to_tag.clone().unwrap_or_default(),
        })
        .collect()
}

/// The proxy's port: every worker sends its requests through it.
const PROXY_PORT: u16 = 5080;

/// How soon after a message of the call a probe rides it: sent in the turn
/// that message's arrival takes.
const RIDES_WITHIN_MS: u64 = 50;

/// How far two probes of one leg may stray from one period apart: the
/// milliseconds a turn takes on the paused clock.
const SCHEDULE_SLACK_MS: u64 = 50;

/// The two legs a probe goes to: the caller's and the callee's.
const LEGS: usize = 2;

/// When the caller sent `method`, first.
fn sent_by_alice(entries: &[RecordedSipEntry], method: Method) -> u64 {
    let alice: SocketAddr = ALICE.parse().expect("alice's address");
    CaptureIndex::new(entries.to_vec())
        .iter()
        .find(|(_, e, m)| e.from == alice && m.method() == Some(&method))
        .map(|(_, e, _)| e.sent_ms)
        .unwrap_or_else(|| panic!("alice sent {method:?}"))
}

/// The port of the worker that answered the INVITE: the call's primary,
/// whose port a restart keeps.
fn primary_port(entries: &[RecordedSipEntry]) -> u16 {
    let bob: SocketAddr = BOB.parse().expect("bob's address");
    CaptureIndex::new(entries.to_vec())
        .iter()
        .find(|(_, e, m)| {
            e.to.port() == PROXY_PORT
                && e.from != bob
                && m.status() == Some(200)
                && m.cseq_method == Method::Invite
        })
        .map(|(_, e, _)| e.from.port())
        .expect("a worker answered the INVITE")
}

/// The probes of `probes` to each leg, by leg, in sending order.
fn by_leg(probes: &[Probe]) -> BTreeMap<&str, Vec<&Probe>> {
    let mut legs: BTreeMap<&str, Vec<&Probe>> = BTreeMap::new();
    for p in probes {
        legs.entry(p.leg.as_str()).or_default().push(p);
    }
    legs
}

/// The lapses of a known defect in the killed primary's cell: the takeover
/// copy of the quiet call lets its limiter set lapse while the call is up,
/// once before the INFO and once after it.
const QUIET_COPY_LAPSES: OwnedLapses = OwnedLapses {
    calls: 2,
    owner: "ADR-0055 §2 (a takeover copy of a quiet live call lets its limiter set lapse)",
};

fn replay(incident: Incident, owned: Option<OwnedLapses>) -> Vec<RecordedSipEntry> {
    let at = TurnAt { turn: ACK_TURN, point: TurnPoint::Left };
    sweep::replay_capture(&QuietThenInfo, incident, SyncLevel::Applied, at, owned)
}

/// The survivor sends no keepalive on its own clock while the taken-over
/// call is quiet, and at most one per leg riding the caller's INFO; the cell
/// otherwise equals the uncut run.
#[test]
fn after_a_takeover_keepalives_ride_the_calls_messages() {
    let entries = replay(Incident::PrimaryKilled, Some(QUIET_COPY_LAPSES));
    let info_at = sent_by_alice(&entries, Method::Info);
    let primary = primary_port(&entries);
    let probes = probes(&entries);
    for p in &probes {
        assert_ne!(p.from.port(), primary, "a probe from the killed primary: {p:?}");
        assert!(
            (info_at..=info_at + RIDES_WITHIN_MS).contains(&p.at_ms),
            "a probe on the survivor's own clock, at {} ms, the INFO at {info_at} ms: {p:?}",
            p.at_ms
        );
    }
    for (leg, sent) in by_leg(&probes) {
        assert!(sent.len() <= 1, "more than one probe riding the INFO to leg {leg}: {sent:?}");
    }
}

/// The restarted primary's reclaim restores the schedule: each leg is probed
/// every period from the reclaim on, its first probe no later than the uncut
/// run's, as many as the uncut run sends before the BYE.
#[test]
fn a_reclaim_restores_the_keepalive_schedule() {
    let entries = replay(Incident::PrimaryRebooted, None);
    let established = sent_by_alice(&entries, Method::Ack);
    let bye_at = sent_by_alice(&entries, Method::Bye);
    let period = u64::try_from(PERIOD_SEC).expect("a positive period") * 1000;
    let uncut_count = usize::try_from((bye_at - established) / period).expect("a count");
    let primary = primary_port(&entries);
    let probes = probes(&entries);
    for p in &probes {
        assert_eq!(p.from.port(), primary, "a probe from another than the primary: {p:?}");
    }
    let legs = by_leg(&probes);
    assert_eq!(legs.len(), LEGS, "both legs probed: {probes:?}");
    for (leg, sent) in legs {
        assert_eq!(sent.len(), uncut_count, "leg {leg} probed as often as uncut: {sent:?}");
        assert!(sent[0].at_ms <= established + period, "leg {leg}'s first probe late: {sent:?}");
        for pair in sent.windows(2) {
            let gap = pair[1].at_ms - pair[0].at_ms;
            assert!(gap.abs_diff(period) <= SCHEDULE_SLACK_MS, "leg {leg} probed {gap} ms apart");
        }
    }
}
