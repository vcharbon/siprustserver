//! The network between a leg's party and the system (§12.3): what the case
//! states of it, what its sockets stand behind during the run, the instants
//! its outages and rebinds fall at, and which of the packets the recording
//! shows arriving its translator let in. The recording stands outside the
//! path: it holds what left it, so the system owes only that.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use pivot_schema::media::StreamStart;
use pivot_schema::path::{CasePath, PathHop};
use rtp_trace::{MediaRecord, MediaTrace};
use sip_net::UdpEndpoint;
use sip_net_testkit::path::{Hop, Path, PathEndpoint};

use super::director::LegRun;

/// The path of one leg's party; the default one meets the system directly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegPath {
    hops: Vec<Hop>,
    outages: Vec<(StreamStart, Duration)>,
    translator: Option<Translator>,
}

/// The address translator a party stands behind.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Translator {
    /// The address its party's descriptions state.
    private: IpAddr,
    /// The leg whose address every party behind it leaves from.
    public_of: String,
    filtered: bool,
    rebinds: Vec<StreamStart>,
}

impl LegPath {
    /// `leg`'s path as `stated` has it. A private address that does not
    /// parse is the lint's (`path/nat-private`), and no translator.
    pub(super) fn of(stated: &CasePath, leg: &str) -> Self {
        let mut path = LegPath::default();
        for hop in &stated.hops {
            match hop {
                PathHop::Nat { private, filtered, rebinds } => {
                    let address = private.get(leg).and_then(|address| address.parse().ok());
                    path.translator = address.map(|private| Translator {
                        private,
                        public_of: stated.legs.first().map_or(leg, String::as_str).to_string(),
                        filtered: *filtered,
                        rebinds: rebinds.clone(),
                    });
                }
                PathHop::Loss { percent, burst } => {
                    path.hops.push(Hop::Loss { percent: *percent, burst: *burst });
                }
                PathHop::Outage { start, lasts_us } => {
                    path.outages.push((start.clone(), Duration::from_micros(*lasts_us)));
                }
                PathHop::Delay { by_us, jitter_us } => path.hops.push(Hop::Delay {
                    by: Duration::from_micros(*by_us),
                    jitter: Duration::from_micros(*jitter_us),
                }),
                PathHop::Duplicate { percent } => {
                    path.hops.push(Hop::Duplicate { percent: *percent });
                }
            }
        }
        path
    }

    /// The leg whose address its party's media leaves from, where a
    /// translator gives it another's.
    pub(super) fn public_of(&self) -> Option<&str> {
        self.translator.as_ref().map(|translator| translator.public_of.as_str())
    }

    /// The address its party's descriptions state, where a translator hides
    /// it.
    pub(super) fn private(&self) -> Option<IpAddr> {
        self.translator.as_ref().map(|translator| translator.private)
    }

    fn rebinds(&self) -> &[StreamStart] {
        self.translator.as_ref().map(|t| t.rebinds.as_slice()).unwrap_or_default()
    }

    fn filtered(&self) -> bool {
        self.translator.as_ref().is_some_and(|translator| translator.filtered)
    }

    /// How many public port pairs a socket of its party moves through after
    /// its first.
    pub(super) fn further_pairs(&self) -> usize {
        self.rebinds().len()
    }
}

/// What falls on a path at an instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fall {
    Outage(Duration),
    Rebind,
}

/// A leg's path while the run goes on.
pub(super) struct Crossing {
    stated: LegPath,
    path: Path,
    /// The recording's instant of each rebind so far.
    rebound_ms: Mutex<Vec<u64>>,
}

impl Crossing {
    pub(super) fn new(stated: &LegPath) -> Self {
        let path = Path::new(stated.hops.clone(), stated.filtered());
        Self { stated: stated.clone(), path, rebound_ms: Mutex::default() }
    }

    /// `first` behind the path, `then` where each rebind moves it, its draws
    /// those of `seed`; `first` itself where the party meets the system
    /// directly.
    pub(super) fn before(
        &self,
        first: Box<dyn UdpEndpoint>,
        then: Vec<Box<dyn UdpEndpoint>>,
        seed: u64,
    ) -> Box<dyn UdpEndpoint> {
        if self.stated == LegPath::default() {
            return first;
        }
        Box::new(PathEndpoint::new(&self.path, first, then, seed))
    }

    /// What step `step` brings on the path, and how long after it.
    pub(super) fn brought_by(&self, step: &str) -> Vec<(Duration, Fall)> {
        let after =
            |start: &StreamStart| Duration::from_micros(u64::try_from(start.after_us).unwrap_or(0));
        let outages = self.stated.outages.iter().map(|(at, lasts)| (at, Fall::Outage(*lasts)));
        let rebinds = self.stated.rebinds().iter().map(|at| (at, Fall::Rebind));
        let falls = outages.chain(rebinds).filter(|(at, _)| at.step == step);
        falls.map(|(at, fall)| (after(at), fall)).collect()
    }

    /// `fall` comes down at the recording's instant `now_ms`.
    pub(super) fn take(&self, fall: Fall, now_ms: u64) {
        match fall {
            Fall::Outage(lasts) => self.path.cut(lasts),
            Fall::Rebind => {
                self.path.rebind();
                self.rebound_ms.lock().unwrap_or_else(PoisonError::into_inner).push(now_ms);
            }
        }
    }

    /// The public addresses of `then` a socket moved to, each from its
    /// instant.
    pub(super) fn moved(&self, then: &[SocketAddr]) -> Vec<Rebound> {
        let rebound_ms = self.rebound_ms.lock().unwrap_or_else(PoisonError::into_inner);
        let moved = then.iter().zip(rebound_ms.iter());
        moved.map(|(at, from_ms)| Rebound { at: *at, from_ms: *from_ms }).collect()
    }
}

/// Whatever falls on `crossing` at step `step`, each at its instant, `now_ms`
/// reading the recording's clock.
pub(super) fn fall(
    crossing: &Arc<Crossing>,
    step: &str,
    now_ms: impl Fn() -> u64 + Clone + Send + 'static,
) {
    for (after, fall) in crossing.brought_by(step) {
        let (crossing, now_ms) = (crossing.clone(), now_ms.clone());
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            crossing.take(fall, now_ms());
        });
    }
}

/// A public address a translator moved a socket to, and the recording's
/// instant it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rebound {
    pub at: SocketAddr,
    pub from_ms: u64,
}

/// `trace` without the packets a translator kept from its party, and how
/// many it kept out on each of `runs`: those sent to a public port it had
/// left, and where it filters those from an address its party had sent
/// nothing to.
pub(crate) fn entered(trace: &MediaTrace, runs: &[LegRun]) -> (MediaTrace, Vec<u64>) {
    let mut kept_out: Vec<u64> = runs.iter().map(|_| 0).collect();
    let mut gates: BTreeMap<SocketAddr, (usize, bool, Option<u64>)> = BTreeMap::new();
    for (nth, run) in runs.iter().enumerate() {
        for (at, left_ms) in run.public() {
            let above = SocketAddr::new(at.ip(), at.port().saturating_add(1));
            gates.extend([at, above].map(|at| (at, (nth, run.plan.path.filtered(), left_ms))));
        }
    }
    let mut opened: BTreeSet<(SocketAddr, SocketAddr)> = BTreeSet::new();
    let mut enters = |record: &&MediaRecord| {
        if gates.contains_key(&record.from) {
            opened.insert((record.from, record.to));
        }
        let Some((nth, filtered, left_ms)) = gates.get(&record.to) else { return true };
        let shut = left_ms.is_some_and(|left_ms| record.at_ms >= left_ms)
            || (*filtered && !opened.contains(&(record.to, record.from)));
        if let Some(count) = kept_out.get_mut(*nth).filter(|_| shut) {
            *count = count.saturating_add(1);
        }
        !shut
    };
    let records = trace.records().iter().filter(&mut enters).cloned().collect();
    (MediaTrace::new(records), kept_out)
}

#[cfg(test)]
#[path = "path_tests.rs"]
mod tests;
