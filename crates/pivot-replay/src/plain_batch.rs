//! `pivot-replay batch <batch-spec.json>` with nothing registered: the batch
//! process of a hosted lane whose system is the plain hosted one
//! (`crate::plain_hosted`). It serves no backend double: the system decides
//! each route itself, off the dial's `X-Api-Call`. Each cell's run-spec is the
//! binary's own, its lane block `hosted`.
//!
//! Where the batch-spec states `metrics`, its end answers the plain system's
//! `cleanup` gate: each of [`HELD`] there reads 0 within its
//! `metrics_reap_ms`. One left above 0 fails the gate, and fails the cells'
//! `cleanup` line where it reads above what the last ask of the gates left:
//! the calls one ask read are never charged to the cells after it. A set that
//! cannot be read leaves the line not checkable. A batch-spec stating no
//! `metrics` asks the system for nothing: its end waits for no gauge and
//! states no gate, and its cells have no `cleanup` line (ADR-0060 appendix
//! §8, a verification the lane does not ask for).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use pivot_interpreter::DialogIdentity;
use serde::Deserialize;

use crate::batch::gates::Gate;
use crate::batch::{default_work_dir, BackendDouble, Ended, Host, Placed, Registered};
use crate::hosted::{self, HostedLane};
use crate::lanes::correlated::CorrelationSpec;
use crate::lanes::multiplexed::Multiplexed;
use crate::lanes::parties::PartySpec;
use crate::plain::{CLEANUP, DOMAIN, GATES};
use crate::plain_hosted::PlainHosted;
use crate::spec::{LaneSpec, RunSpec};
use crate::verifications::{Gates, Standing};
use crate::{reap, verdict, Case, Failure, RunSummary};

/// How long the batch's end waits for the system to hold no call, where the
/// batch-spec states no `metrics_reap_ms`.
pub const REAP_WITHIN_MS: u64 = 10_000;

/// The longest `metrics_reap_ms` a batch-spec may state: ten minutes.
pub const REAP_CEILING_MS: u64 = 600_000;

/// The gauges that each read 0 on a system holding no call: its active
/// calls, its call map's entries and its SIP routing index's keys. A call
/// the active gauge lets go while the store keeps it is a store-side leak.
pub const HELD: [&str; 3] = ["b2bua_active_calls", "b2bua_store_calls", "b2bua_store_sip_index"];

/// How often the end reads the gauges again while it waits.
const POLL: Duration = Duration::from_millis(250);

/// The batch-spec the harness writes for the plain hosted lane.
#[derive(Debug, Deserialize)]
pub struct BatchSpec {
    /// The lane every cell names.
    pub lane: String,
    /// Where the system publishes Prometheus text, `ip:port`; absent, the
    /// batch asks for no cleanup gate.
    #[serde(default)]
    pub metrics: Option<String>,
    /// How long the batch's end waits for [`HELD`] to read 0, above 0 and at
    /// most [`REAP_CEILING_MS`]. The gate trusts each scrape to read the
    /// system as it is (the upstream runner samples its store at the scrape).
    #[serde(default = "reap_within_ms", deserialize_with = "reap_ms_of")]
    pub metrics_reap_ms: u64,
    /// How the lane's cells are told apart on its fixed called addresses,
    /// which the batch's one multiplexer binds for them all; absent, each
    /// cell binds every endpoint on a socket of its own.
    #[serde(default)]
    pub correlation: Option<CorrelationSpec>,
    /// The lane's parties on TCP or TLS, on a lane stating a correlation. The
    /// batch's end states their connections, under `connections`.
    #[serde(default)]
    pub parties: Vec<PartySpec>,
    /// Where the batch writes what it keeps of its own.
    #[serde(default)]
    pub work_dir: Option<PathBuf>,
}

/// The `metrics_reap_ms` a batch-spec stating none waits.
fn reap_within_ms() -> u64 {
    REAP_WITHIN_MS
}

/// A stated `metrics_reap_ms`, refused at 0 or past [`REAP_CEILING_MS`].
fn reap_ms_of<'de, D: serde::Deserializer<'de>>(stated: D) -> Result<u64, D::Error> {
    let ms = u64::deserialize(stated)?;
    if ms == 0 || ms > REAP_CEILING_MS {
        return Err(serde::de::Error::custom(format!(
            "metrics_reap_ms {ms}: a wait above 0 and at most {REAP_CEILING_MS} ms"
        )));
    }
    Ok(ms)
}

/// The backend double of a system that asks none: it serves nothing, and its
/// address is the unspecified one.
pub struct Unserved;

impl BackendDouble for Unserved {
    type Row = ();

    fn addr(&self) -> SocketAddr {
        SocketAddr::from(([0, 0, 0, 0], 0))
    }

    fn rows(&self) -> Vec<()> {
        Vec::new()
    }

    fn rows_of(&self, _keys: &BTreeSet<String>) -> Vec<()> {
        Vec::new()
    }

    fn key_of(&self, call: &DialogIdentity) -> String {
        call.call_id.clone()
    }

    fn process_us(_row: &()) -> Option<u64> {
        None
    }
}

/// The plain hosted lane's batch.
pub struct PlainBatch {
    metrics: Option<SocketAddr>,
    reap_within: Duration,
    multiplexed: Option<Multiplexed>,
    work_dir: PathBuf,
    /// What [`HELD`] read when the last ask of the gates read it, in its
    /// order: the calls the cells placed since did not leave.
    held_before: Mutex<[u64; HELD.len()]>,
}

impl PlainBatch {
    /// Whether the batch's end reads the system's gauges, its cells'
    /// `cleanup` line pending until it does.
    pub fn reads_gauges(&self) -> bool {
        self.metrics.is_some()
    }

    /// What the batch's end states beside its gates: its parties' connections,
    /// where it has any on some.
    fn report(&self) -> serde_json::Value {
        match self.multiplexed.as_ref().and_then(|on_it| on_it.told(&self.work_dir)) {
            None => serde_json::json!({}),
            Some(Ok(told)) => serde_json::json!({ "connections": told }),
            Some(Err(why)) => {
                serde_json::json!({ "connections": { "unwritten": why.to_string() } })
            }
        }
    }

    /// What the last ask left held, `read` in its place for the next.
    fn replace_held(&self, read: [u64; HELD.len()]) -> [u64; HELD.len()] {
        let mut held = self.held_before.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut held, read)
    }
}

impl Registered for PlainBatch {
    type Spec = BatchSpec;
    type Backend = Unserved;
    type Report = serde_json::Value;

    fn lane(spec: &BatchSpec) -> &str {
        &spec.lane
    }

    fn gates() -> &'static Gates {
        &GATES
    }

    async fn stand(spec: &BatchSpec, seed: u64) -> Result<(PlainBatch, Unserved), Failure> {
        let metrics =
            spec.metrics.as_deref().map(|stated| socket_of("metrics", stated)).transpose()?;
        let reap_within = Duration::from_millis(spec.metrics_reap_ms);
        let multiplexed = match &spec.correlation {
            Some(correlation) => {
                Some(Multiplexed::stand(correlation, &spec.parties, hosted::PENDING).await?)
            }
            None if spec.parties.is_empty() => None,
            None => return Err(Failure::Refused(
                "parties: the cells of a party share its connection, and the batch-spec states \
                     no correlation to tell them apart by"
                    .into(),
            )),
        };
        let held_before = Mutex::default();
        let work_dir = spec.work_dir.clone().unwrap_or_else(|| default_work_dir(seed));
        Ok((PlainBatch { metrics, reap_within, multiplexed, work_dir, held_before }, Unserved))
    }

    fn cell(host: &Host<PlainBatch>, path: &Path, ordinal: u64) -> Result<RunSummary, Failure> {
        let spec = RunSpec::read(path)?;
        let LaneSpec::Hosted(block) = &spec.lane else {
            return Err(Failure::Refused(format!(
                "{}: a batch runs hosted cells only; this one names the simulated lane",
                path.display()
            )));
        };
        if block.name != host.lane {
            return Err(Failure::Refused(format!(
                "{}: the cell names lane {}, the batch runs {}",
                path.display(),
                block.name,
                host.lane
            )));
        }
        let case = Case::load(&spec.case, false, &spec.run.endpoint_addresses)?;
        let cell_spec = path.to_string_lossy();
        let lane = HostedLane {
            name: &block.name,
            out_dir: &spec.out_dir,
            overlay: &spec.run,
            ingress: socket_of("ingress", &block.ingress)?,
            called_side: block
                .called_side
                .as_deref()
                .map(|stated| socket_of("called_side", stated))
                .transpose()?,
            metrics: host.metrics,
            egress_endpoint: &block.egress_endpoint,
            sdp: block.sdp,
            rtp_base: block.rtp_base,
            media_replay: block.media,
            audio: block.audio(),
            judging: block.judging(),
            srtp: block.srtp.clone(),
            domain: DOMAIN,
            trunk: "",
            multiplexed: host.multiplexed.as_ref(),
            hangup: host.hangup(&cell_spec),
            on_call_state: host.on_call_state(&cell_spec),
        };
        let system = PlainHosted {
            host,
            spec: &cell_spec,
            out_dir: &spec.out_dir,
            routes_itself: block.routes_itself,
        };
        hosted::run(&lane, &case, host.seed, ordinal, &system)
    }

    async fn end(host: &Host<PlainBatch>, placed: &[Placed]) -> Ended<serde_json::Value> {
        if let Some(multiplexed) = &host.multiplexed {
            multiplexed.logged().await;
            multiplexed.run_ended().await;
        }
        let Some(metrics) = host.metrics else {
            return Ended {
                gates: Vec::new(),
                charged: Vec::new(),
                settled: Vec::new(),
                report: host.report(),
            };
        };
        host.waiting.step(format!(
            "the system to hold no call (at most {} ms)",
            host.reap_within.as_millis()
        ));
        let mut charged = Vec::new();
        let (gate, standing) = match reaped(metrics, host.reap_within).await {
            Reaped::Clean => {
                host.replace_held([0; HELD.len()]);
                (Gate::over(CLEANUP, None), Standing::Judged)
            }
            Reaped::Held(read) => {
                let before = host.replace_held(read);
                let mut why = format!(
                    "the system still held {} {} ms after the batch's last cell, at {metrics}",
                    above_zero(&read),
                    host.reap_within.as_millis()
                );
                if before.iter().any(|&n| n > 0) {
                    why.push_str(&format!("; held before these cells: {}", above_zero(&before)));
                }
                if read.iter().zip(&before).any(|(now, before)| now > before) {
                    charged = charge(placed, &why);
                }
                (Gate::over(CLEANUP, Some(why)), Standing::Judged)
            }
            Reaped::Unread(why) => {
                (Gate::unchecked(CLEANUP, why.clone()), Standing::Unchecked(why))
            }
        };
        Ended {
            gates: vec![gate],
            charged,
            settled: vec![(CLEANUP, standing)],
            report: host.report(),
        }
    }
}

/// `stated` as a socket, or the batch-spec refused naming its `field`.
fn socket_of(field: &str, stated: &str) -> Result<SocketAddr, Failure> {
    stated.parse().map_err(|e| Failure::Refused(format!("{field} {stated:?}: {e}")))
}

/// Every placed cell's verdict failed with the reap breach `why`; the
/// bundles charged.
fn charge(placed: &[Placed], why: &str) -> Vec<PathBuf> {
    placed
        .iter()
        .filter_map(|cell| {
            let mut charged = verdict::read(&cell.bundle).ok()?;
            reap::record(&[Err(why.to_string())], &mut charged);
            verdict::write(&cell.bundle, &charged, &GATES).ok()?;
            Some(cell.bundle.clone())
        })
        .collect()
}

/// What the system's gauges read at the batch's end.
#[derive(Debug, PartialEq, Eq)]
pub enum Reaped {
    /// Each of [`HELD`] read 0 on one scrape.
    Clean,
    /// They never all read 0 within the bound: what the last scrape read.
    Held([u64; HELD.len()]),
    /// They were never read.
    Unread(String),
}

/// Reads [`HELD`] at `metrics` until each is 0 on one scrape or `within`
/// elapsed.
pub async fn reaped(metrics: SocketAddr, within: Duration) -> Reaped {
    let deadline = tokio::time::Instant::now() + within;
    let mut last = None;
    loop {
        let read = tokio::task::spawn_blocking(move || crate::sut::gauges(metrics, &HELD))
            .await
            .ok()
            .flatten();
        match read {
            Some(read) if read.iter().all(|&n| n == 0) => return Reaped::Clean,
            Some(read) => last = <[u64; HELD.len()]>::try_from(read).ok(),
            None => {}
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return match last {
                Some(read) => Reaped::Held(read),
                None => Reaped::Unread(format!("{} at {metrics} never answered", HELD.join(", "))),
            };
        }
        tokio::time::sleep(POLL.min(deadline - now)).await;
    }
}

/// The gauges of [`HELD`] that `read` states above 0, each with its value.
fn above_zero(read: &[u64]) -> String {
    HELD.iter()
        .zip(read)
        .filter(|(_, &n)| n > 0)
        .map(|(name, n)| format!("{name} {n}"))
        .collect::<Vec<_>>()
        .join(", ")
}
