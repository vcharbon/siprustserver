//! What a load binder's agent costs the allocator: its bind allocates for
//! its endpoint, its transaction view, its dialog table, its step counter and
//! the cells its clones share (its advertised address, its decoration, its
//! Contact form), and nothing for media, which no load agent binds. One thread on
//! the paused clock, so the count is the same on every run. The bind's
//! figures are a ceiling on totals: one more allocation per agent, a hold
//! on media of its own among them, fails here; a hold the binder allocates
//! once and shares among its agents is not counted in any agent's bind, and
//! a change that allocates for media and saves as much elsewhere passes.

use std::time::Duration;

use alloc_counter::{measure, CountingAlloc};
use scenario_harness::AgentBinder;

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// What the bind of one load agent allocates at most, the run's warm-up
/// agent bound before.
const BIND_ALLOCS: usize = 21;

/// What the bind of one load agent allocates at most, in bytes: its dialog
/// table among them, which holds the dialogs a sent BYE leaves in the Mortal
/// state until that BYE's final (RFC 5407 §2).
const BIND_BYTES: usize = 2958;

#[test]
fn a_load_bound_agent_allocates_nothing_for_media() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let binder = AgentBinder::fake(1, Duration::from_secs(1), false);
    rt.block_on(binder.agent("warm-up", "127.0.0.1:5060"));
    let (agent, bind) = measure(|| rt.block_on(binder.agent("caller", "127.0.0.1:5062")));
    eprintln!("a load agent's bind: {bind:?}");
    assert!(bind.allocs <= BIND_ALLOCS, "{bind:?}");
    assert!(bind.bytes <= BIND_BYTES, "{bind:?}");
    drop(agent);
}
