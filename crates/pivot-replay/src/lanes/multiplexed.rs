//! The batch's one multiplexer on a lane stating a correlation
//! (`crate::lanes::correlated`): stood on the batch's runtime over the
//! lane's fixed called addresses, and those of its parties on connections,
//! it binds each cell's endpoints at them with the cell's keys, every other
//! endpoint on a socket of its own. A request of any method bearing a running cell's key reaches that cell,
//! which judges it by its own rules; a request that reaches no cell is
//! refused as a UA knowing no such call refuses it (`sip_mux`'s
//! `route_by_key` and `refuse_uncorrelated`), and each datagram that
//! reaches no cell is stated on the batch's stderr, failing nothing.
//!
//! Two cells bearing one key never run at once: a cell refused a key
//! (another cell holds it, or it cools after a cell that did not end clean)
//! waits, before its run starts, until a cell releases its keys or the
//! cooling ends, then binds again on a fresh network.
//!
//! An endpoint bound here places calls and is dialled on its one socket, or
//! its party's one connection (`crate::lanes::parties`). Behind a system that
//! keeps the Call-ID, a limit: where both ends of a call are at one address,
//! the leg back is an arrival that reaches no cell, and the cell fails.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use pivot_interpreter::HangUp;
use scenario_harness::AgentBinder;
use sip_clock::Clock;
use sip_mux::{CallRouting, Correlation, EndpointSpec, MuxCore, MuxNetwork, Role};
use sip_net::{BindErrorReason, RealSignalingNetwork, SignalingNetwork};
use tokio::sync::mpsc::UnboundedSender;

use crate::lanes::bind::{Bound, Held};
use crate::lanes::correlated::{CellKeys, CorrelationSpec, Strategy};
use crate::lanes::parties::{Parties, PartySpec};
use crate::{Case, Failure};

/// Each call's inbox on the multiplexer, in datagrams.
const INBOX: usize = 256;

/// How long a cell refused a key another cell holds waits for a release
/// before it tries again whatever it heard, and the longest any wait for a
/// turn lasts before the cell reads whether it is told to hang up.
const RECHECK: Duration = Duration::from_secs(1);

/// The least a cell held back on a cooling key waits before it binds again,
/// so that a cooling ending as it is read never turns the wait into a spin.
const COOLED: Duration = Duration::from_millis(20);

/// The batch's multiplexer and what each cell binds on it by.
pub struct Multiplexed {
    core: Arc<MuxCore>,
    correlation: Correlation,
    strategy: Strategy,
    addresses: BTreeSet<SocketAddr>,
    /// Those of its parties on connections, where the lane has any.
    parties: Option<Parties>,
    window: Duration,
    turns: Arc<Turns>,
    /// Where the observer hands each arrival that reaches no cell.
    log: UnboundedSender<Logged>,
}

/// What the multiplexer's observer hands the batch's writer of the arrivals
/// that reach no cell.
enum Logged {
    /// An arrival: the multiplexer's reason and the datagram.
    Arrival(String, Vec<u8>),
    /// Told once every arrival handed before it is written.
    Flush(tokio::sync::oneshot::Sender<()>),
}

/// The writer, on the current runtime, of each arrival handed it, a line
/// [`uncorrelated`] states under `correlation`, outside every socket's lock.
fn write_uncorrelated(correlation: Correlation) -> UnboundedSender<Logged> {
    let (log, mut handed) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(logged) = handed.recv().await {
            match logged {
                Logged::Arrival(reason, raw) => {
                    eprintln!("{}", uncorrelated(&correlation, &reason, &raw));
                }
                Logged::Flush(done) => {
                    let _ = done.send(());
                }
            }
        }
    });
    log
}

/// How a cell binds on the multiplexer: its keys, how long its legs may
/// wait for their first INVITE, its ids' seed, its endpoints' clock and
/// how long they wait on the wire.
pub struct CellBind<'a> {
    pub case: &'a Case,
    pub keys: &'a CellKeys,
    pub nonce: &'a str,
    pub pending_for: Duration,
    pub seed: u64,
    pub clock: Clock,
    pub timeout: Duration,
    /// What tells the cell to hang up: it gives up its turn.
    pub hangup: &'a HangUp,
}

impl Multiplexed {
    /// The multiplexer `spec` states, bound on the current runtime over its
    /// addresses and those of `parties`, each of these connected, its pending
    /// legs reaped past `pending`.
    pub async fn stand(
        spec: &CorrelationSpec,
        parties: &[PartySpec],
        pending: Duration,
    ) -> Result<Self, Failure> {
        let correlation = spec.correlation()?;
        let window = spec.window()?;
        let mut addresses = spec
            .addresses
            .iter()
            .map(|stated| {
                stated
                    .parse::<SocketAddr>()
                    .map_err(|e| Failure::Refused(format!("correlation: address {stated:?}: {e}")))
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        if addresses.is_empty() {
            return Err(Failure::Refused("correlation: names no fixed called address".into()));
        }
        addresses.extend(parties.iter().map(|party| party.address));
        let specs = addresses.iter().map(|addr| EndpointSpec { addr: *addr, role: Role::Callee });
        let (clock, real) = (Clock::system(), Arc::new(RealSignalingNetwork::new()));
        let connected = match parties {
            [] => None,
            _ => Some(Parties::over(real.clone(), parties, &clock)?),
        };
        let fabric: &dyn SignalingNetwork = match &connected {
            Some(parties) => parties.fabric(),
            None => real.as_ref(),
        };
        let correlated = correlation.clone();
        let core =
            MuxCore::bind_on(fabric, specs.collect(), correlated, INBOX, 0, pending, clock.clone())
                .await
                .map_err(|e| Failure::Environment(format!("bind the multiplexer: {e}")))?;
        core.route_by_key();
        core.refuse_uncorrelated();
        let log = write_uncorrelated(correlation.clone());
        let observer = log.clone();
        core.on_orphan(move |reason, raw| {
            let _ = observer.send(Logged::Arrival(reason.to_string(), raw.to_vec()));
        });
        if let Some(parties) = &connected {
            parties.connected(&core).await?;
        }
        Ok(Multiplexed {
            core,
            correlation,
            strategy: spec.strategy,
            addresses,
            parties: connected,
            window,
            turns: Arc::default(),
            log,
        })
    }

    /// Once every arrival the multiplexer handed its observer so far is
    /// written on the batch's stderr: what the batch's end waits for.
    pub async fn logged(&self) {
        let (done, written) = tokio::sync::oneshot::channel();
        if self.log.send(Logged::Flush(done)).is_ok() {
            let _ = written.await;
        }
    }

    /// Whether the multiplexer binds `addr`.
    pub fn holds(&self, addr: SocketAddr) -> bool {
        self.addresses.contains(&addr)
    }

    /// How long a cell stays bound to its keys after its last step.
    pub fn window(&self) -> Duration {
        self.window
    }

    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    pub fn correlation(&self) -> &Correlation {
        &self.correlation
    }

    /// The parties on connections, where the lane has any.
    pub fn parties(&self) -> Option<&Parties> {
        self.parties.as_ref()
    }

    /// What becomes of the parties' connections, as [`Parties::told`] tells it, where the lane
    /// has any.
    pub fn told(&self, work_dir: &std::path::Path) -> Option<Result<serde_json::Value, Failure>> {
        self.parties.as_ref().map(|parties| parties.told(work_dir, &self.core))
    }

    /// The gates covered the cells so far: the next is the first of another run.
    pub async fn run_ended(&self) {
        if let Some(parties) = &self.parties {
            parties.run_ended().await;
        }
    }

    /// `cell`'s endpoints bound, those at a fixed called address on the
    /// multiplexer under its keys, the others on sockets of their own;
    /// each refusal of a key waited out first, on the calling thread,
    /// before `runtime` runs anything of the cell, and the parties connected
    /// where it is the first of its run ([`Parties::ready`]). A cell told to hang up
    /// while it waits is stopped within a second.
    pub fn bind(
        &self,
        runtime: &tokio::runtime::Runtime,
        cell: &CellBind<'_>,
    ) -> Result<(AgentBinder, Bound), Failure> {
        if let Some(parties) = &self.parties {
            runtime.block_on(parties.ready(cell.hangup))?;
        }
        loop {
            if cell.hangup.raised() {
                return Err(Failure::Stopped("told to hang up before it placed a call".into()));
            }
            let released = self.turns.seen();
            match runtime.block_on(self.attempt(cell)) {
                Ok(bound) => return Ok(bound),
                Err(Attempt::Failed(failure)) => return Err(failure),
                Err(Attempt::HeldBack) => {
                    self.turns.wait(released, self.cooling(cell.keys).min(RECHECK))
                }
                Err(Attempt::Taken) => self.turns.wait(released, RECHECK),
            }
        }
    }

    /// One bind of every endpoint of `cell` on a fresh network.
    async fn attempt(&self, cell: &CellBind<'_>) -> Result<(AgentBinder, Bound), Attempt> {
        let net = Arc::new(self.network(cell));
        let binder = AgentBinder::mux(net.clone(), cell.clock.clone(), cell.timeout, true);
        if let Some(sides) = self.core.sides() {
            binder.audit_at_sides(sides);
        }
        binder.seed_ids(cell.seed);
        let mut bound = Bound::default();
        for endpoint in &cell.case.document.endpoints {
            let asked = cell.case.endpoint_addrs[&endpoint.id];
            match binder.try_agent(endpoint.id.as_str(), asked).await {
                Ok(agent) => bound.insert(&endpoint.id, agent),
                Err(e) if self.holds(asked) && e.reason == BindErrorReason::HeldBack => {
                    return Err(Attempt::HeldBack)
                }
                Err(e) if self.holds(asked) && e.reason == BindErrorReason::AlreadyBound => {
                    return Err(Attempt::Taken)
                }
                Err(e) => return Err(Attempt::Failed(Failure::Environment(format!("{e}")))),
            }
        }
        bound.hold(Held::new(net, self.turns.clone()));
        Ok((binder, bound))
    }

    /// The network of one attempt: a leg at each fixed called address `cell`
    /// binds, under its keys, its first the token (the cell's nonce where it
    /// holds none); every other address bound on real UDP.
    fn network(&self, cell: &CellBind<'_>) -> MuxNetwork {
        let mut keys = cell.keys.keys.iter();
        let token = keys.next().map_or(cell.nonce, String::as_str);
        let routing = keys.fold(CallRouting::new(token), |routing, key| routing.key(key.clone()));
        let routing = cell.case.document.endpoints.iter().fold(routing, |routing, endpoint| {
            let asked = cell.case.endpoint_addrs[&endpoint.id];
            if self.holds(asked) {
                routing.leg(asked, endpoint.id.clone())
            } else {
                routing
            }
        });
        let others: Arc<dyn SignalingNetwork> = Arc::new(RealSignalingNetwork::new());
        self.core.network(routing.pending_for(cell.pending_for)).with_others(others)
    }

    /// How long the coolest of `keys` still cools: the wait of a cell held
    /// back on one of them.
    fn cooling(&self, keys: &CellKeys) -> Duration {
        let now = tokio::time::Instant::now();
        keys.keys
            .iter()
            .filter_map(|key| self.core.cooling_until(key))
            .map(|until| until.saturating_duration_since(now))
            .max()
            .unwrap_or(RECHECK)
            .max(COOLED)
    }
}

/// Why one attempt bound no cell.
enum Attempt {
    /// A key cools after a cell that did not end clean.
    HeldBack,
    /// A key is another running cell's.
    Taken,
    Failed(Failure),
}

/// The line stating a datagram that reached no cell: the multiplexer's
/// reason, the key `correlation` reads from it, its first line and Call-ID.
pub fn uncorrelated(correlation: &Correlation, reason: &str, raw: &[u8]) -> String {
    let key = correlation.key(raw).unwrap_or_else(|| "none".to_string());
    let line = String::from_utf8_lossy(raw).lines().next().unwrap_or_default().to_string();
    let call_id = sip_message::sniff::call_id(raw).unwrap_or_default();
    format!("replay batch: correlated to no cell ({reason}), key {key}: {line}, Call-ID {call_id}")
}

/// The cells' turns on their keys: how many released theirs so far, and
/// the wake of a cell waiting on one.
#[derive(Default)]
pub struct Turns {
    released: Mutex<u64>,
    changed: Condvar,
}

impl Turns {
    /// How many cells released their keys so far.
    fn seen(&self) -> u64 {
        *self.released.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A cell released its keys: every waiting cell tries again.
    pub fn passed(&self) {
        let mut released = self.released.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *released += 1;
        self.changed.notify_all();
    }

    /// Wait until a cell released its keys after `seen` releases, or
    /// `within` passed.
    fn wait(&self, seen: u64, within: Duration) {
        let released = self.released.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let _waited = self.changed.wait_timeout_while(released, within, |now| *now == seen);
    }
}

#[cfg(test)]
#[path = "multiplexed_tests.rs"]
mod tests;
