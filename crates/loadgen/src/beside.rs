//! What a product runs beside each placed call, its parties' media the first
//! use: told of the call once its agents are bound, before its scenario is
//! built, it names the address each role takes its media at, follows the
//! call off the call's own binder, and is told of its end. The driver holds
//! no media of its own.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use scenario_harness::{Agent, AgentBinder};
use sip_clock::Clock;
use sip_net::SignalingNetwork;

use crate::driver::Run;
use crate::scenarios::ScenarioId;

/// A run's product beside its calls ([`Driver::with_beside`](crate::Driver::with_beside)).
pub trait Beside: Send + Sync {
    /// Where the binder of a call binds every address the run defines no
    /// endpoint at.
    fn network(&self) -> Arc<dyn SignalingNetwork>;

    /// What runs beside the call `starting`, `None` where nothing does. An
    /// `Err` places no call: the run counts a generator failure, which is no
    /// verdict on the system.
    fn start(&self, starting: &Starting<'_>) -> Result<Option<Box<dyn BesideCall>>, String>;
}

/// A call about to be built, its agents bound.
pub struct Starting<'a> {
    pub id: ScenarioId,
    /// The call's correlation token, its [`CallEnv::token`](crate::CallEnv::token).
    pub token: &'a str,
    /// The clock `binder` records on.
    pub clock: &'a Clock,
    pub binder: &'a AgentBinder,
    pub caller: &'a Agent,
    /// The callee legs, each under its role.
    pub callees: &'a [(&'static str, Agent)],
}

/// What runs beside one call.
#[async_trait]
pub trait BesideCall: Send {
    /// Where each role takes its media ([`CallEnv::media`](crate::CallEnv::media)).
    fn media(&self) -> Vec<(&'static str, SocketAddr)>;

    /// The call's scenario ended, whatever its verdict, and its agents are
    /// not released yet. A panic is counted as a generator failure.
    async fn ended(self: Box<Self>, binder: &AgentBinder);
}

/// What `run`'s product runs beside the call `starting`, or why it could not
/// start for it.
pub(crate) fn start(
    run: &Run,
    starting: &Starting<'_>,
) -> Result<Option<Box<dyn BesideCall>>, String> {
    let Some(beside) = &run.beside else { return Ok(None) };
    let started = beside.start(starting);
    started.inspect_err(|why| eprintln!("[loadgen] a {} call was not placed: {why}", starting.id))
}
