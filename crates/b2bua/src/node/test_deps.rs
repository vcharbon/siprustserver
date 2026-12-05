//! The dependencies of a node a unit test spawns: the configuration the test
//! gives, the store and the CDR writer in memory, no limiter, a decision
//! routing every call to the discard port, every injected seam at its
//! default, so no store or wire fault injected, and nothing wired beyond.

use std::sync::Arc;

use sip_clock::Clock;
use sip_txn::IdGen;

use super::B2buaDeps;
use crate::cdr::InMemoryCdrWriter;
use crate::config::B2buaConfig;
use crate::decision::ScriptedDecisionEngine;
use crate::limiter::NoopLimiter;
use crate::metrics::B2buaMetrics;
use crate::store::InMemoryCallStore;

/// A node's dependencies under `config` and `clock`, its identifiers drawn
/// from `seed`.
pub(crate) fn test_deps(config: B2buaConfig, clock: Clock, seed: u64) -> B2buaDeps {
    B2buaDeps {
        config,
        identity: String::new(),
        decision: Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 9)),
        limiter: Arc::new(NoopLimiter),
        cdr: Arc::new(InMemoryCdrWriter::new()),
        store: Arc::new(InMemoryCallStore::new()),
        store_faults: Default::default(),
        wire_faults: Default::default(),
        turn_probe: Default::default(),
        clock,
        id_gen: Arc::new(IdGen::seeded(seed)),
        refusals: None,
        deferred_ceilings: None,
        replication: None,
        metrics: B2buaMetrics::new(),
        adaptation_http: None,
        compose: crate::rules::ComposeOptions::default(),
        capacity: None,
        generations: None,
        rewrite_notes: None,
        release_on: None,
    }
}
