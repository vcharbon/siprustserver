//! `repl` — the b2bua HA replication layer (ADR-0011): the store + changelog;
//! the serve-loop ([`ReplServer`]), the per-peer client FSM ([`Puller`]), and
//! the topology-driven [`ReplicationSupervisor`] — forward Replog tailing; and
//! Bootstrap re-hydration: the server's lazy-batch `bak:{caller}` KEYS scan
//! ([`ReplServer`]), the puller's `Bootstrapping` state + the hard-timer
//! backstop ([`Puller`]), and the supervisor's
//! `bootstrap_complete`/`all_bootstrapped` readiness signal
//! ([`ReplicationSupervisor`]). Readiness/OPTIONS lives in `readiness`.
//!
//! - [`Changelog`] — node-global monotonic counter over per-peer compacted
//!   ref-logs (the in-process `propagate:{peer}` ZSET equivalent). Bodies are
//!   read live from the store at drain time (ADR-0011 X3); deletes leave a
//!   TTL-reaped tombstone; dead peers auto-clean.
//! - [`ReplicatingCallStore`] — a [`CallStore`](crate::store::CallStore) that
//!   stores `Arc<[u8]>` bodies (ADR-0011 X8), honours the HA params the in-memory
//!   impl no-ops (`peer`/`direction`/`call_gen`/`ttl`), and **atomically bumps
//!   the changelog** on every mutation.

mod awake;
mod backend_gate;
mod bulk_reclaims;
mod changelog;
mod departed;
mod discharged;
mod incarnation;
mod peer_body;
mod peer_resolver;
mod peer_sip;
mod puller;
mod readiness;
mod replication;
mod resurrection;
mod router_sink;
mod self_endpoint;
mod server;
mod store;
mod supervisor;
mod thaw_fence;
mod verdict_bounds;
mod write_path;

pub use awake::Awake;
pub use bulk_reclaims::BulkReclaims;
pub use changelog::{
    BacklogMarks, BodySource, Changelog, DeleteStated, FlowLiveness, Reach, RefMeta,
    DEFAULT_DEAD_PEER_TTL_MS,
};
pub use departed::{departed_probe, DepartedCount, DepartedProbe};
pub use discharged::{DischargedIdentities, DISCHARGED_MAX, DISCHARGED_WINDOW};
pub(crate) use peer_body::decode_peer_body;
pub use peer_resolver::{AddrResolver, FnPeerResolver, PeerResolver};
pub use peer_sip::{PeerSip, SipLookup};
pub use puller::{Attempt, ConnectNow, Puller, PullerConfig, PullerStatus, ROUTER_AGE_BOUND};
pub use readiness::{
    CordonRefused, OptionsReport, Readiness, ReadinessSource, ReadinessState, Refusal,
};
pub use replication::{replication_target, ReplicationPlan};
pub use resurrection::RESURRECTION_TOMBSTONE_MS;
pub use router_sink::RouterSink;
pub use self_endpoint::{SelfEndpoint, WithdrawalCondition};
pub use server::{ReplServer, ServeConfig};
pub use store::ReplicatingCallStore;
pub use supervisor::{Hearing, PeerLink, ReplicationSupervisor, HEARD_WITHIN};
pub use thaw_fence::{ThawBounds, ThawFence, DEFAULT_FREEZE_GAP_MS, DEFAULT_THAW_CATCHUP_MS};
pub use verdict_bounds::{VerdictBounds, DEFAULT_HOLD_MS as DEFAULT_VERDICT_HOLD_MS};
pub use write_path::{SyncLevel, WritePath};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod anchor_tests;

#[cfg(test)]
mod backup_readiness_tests;

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod departed_tests;

#[cfg(test)]
mod departure_signal_tests;

#[cfg(test)]
mod idle_wait_tests;

#[cfg(test)]
mod heal_reach_tests;

#[cfg(test)]
mod link_liveness_tests;

#[cfg(test)]
mod membership_sync_tests;

#[cfg(test)]
mod s5_tests;

#[cfg(test)]
mod s6_tests;

#[cfg(test)]
mod s7_tests;

#[cfg(test)]
mod s8_tests;

#[cfg(test)]
mod s10_tests;

#[cfg(test)]
mod s11_tests;

#[cfg(test)]
mod call_bodies_tests;

#[cfg(test)]
mod s12_tests;

#[cfg(test)]
mod s13_tests;
#[cfg(test)]
mod stated_answer_tests;

#[cfg(test)]
mod frame_cap_tests;
#[cfg(test)]
mod panicked_entry_tests;
#[cfg(test)]
mod rewritten_entry_tests;

#[cfg(test)]
mod reused_ref_tests;

#[cfg(test)]
mod bootstrap_link_rate_tests;

#[cfg(test)]
mod bootstrap_drop_tests;

#[cfg(test)]
mod puller_restart_tests;

#[cfg(test)]
mod reconcile_restart_tests;

#[cfg(test)]
mod refused_connect_tests;

#[cfg(test)]
mod scripted_peer;

#[cfg(test)]
mod verdict_confirmation_tests;

#[cfg(test)]
mod real_transport_tests;

#[cfg(test)]
mod proto_ver_tests;

#[cfg(test)]
mod accept_bounds_tests;

#[cfg(test)]
mod write_path_tests;

#[cfg(test)]
mod written_here_tests;
