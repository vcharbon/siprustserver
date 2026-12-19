//! What a worker's start refuses of its environment and its final
//! configuration before any socket is bound: the addresses
//! [`RunnerEnv::bind`] resolves and the homes it refuses (`homes_env`), then
//! the generic relations [`RunnerBase::spawn`](crate::RunnerBase::spawn)
//! checks ([`ConfigCheck`]) but replication's, which come with its setup.
//! The bind and the spawn run these same checks; an embedder that hosts the
//! worker on a network of its own refuses what they refuse.

use std::net::SocketAddr;

use b2bua::config::B2buaConfig;

use crate::{homes_env, resolve, ConfigCheck, RunnerEnv};

impl RunnerEnv {
    /// The listen and metrics addresses resolved, `Err` the bind's refusal:
    /// one that does not resolve, or homes `homes_env` refuses on that
    /// listen address.
    pub(crate) fn bound_addresses(&self) -> Result<(SocketAddr, SocketAddr), String> {
        let listen = resolve(&self.listen)?;
        let metrics = resolve(&self.metrics_addr)?;
        match homes_env::refusal(self, listen) {
            Some(refusal) => Err(refusal),
            None => Ok((listen, metrics)),
        }
    }

    /// `Err` is the refusal the bind gives this environment before any
    /// socket is bound: an address that does not resolve, or homes it
    /// refuses.
    pub fn refusal_at_bind(&self) -> Result<(), String> {
        self.bound_addresses().map(|_| ())
    }

    /// `Err` is the refusal the bind and then the spawn give this
    /// environment with `config` as the worker's final configuration, but
    /// for replication's relations: the bind's first
    /// ([`refusal_at_bind`](Self::refusal_at_bind)), then every generic
    /// violation in one message ([`ConfigCheck::into_result`]).
    pub fn refusal_unbound(&self, config: &B2buaConfig) -> Result<(), String> {
        self.refusal_at_bind()?;
        let mut check = ConfigCheck::new();
        check.of_worker(self, config);
        check.into_result()
    }
}
