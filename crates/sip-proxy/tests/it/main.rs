//! Every `sip-proxy` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=sip-proxy) & binary(it)' <module>::`.

mod common;

mod active_active;
mod backup_named_while_away;
mod contained_panic;
mod first_ingress_bound;
mod first_view;
mod flooded_shard;
mod health_probe_late_reply;
mod ingress_trust;
mod intake_shed_sender;
mod load_balancer;
mod load_balancer_routing;
mod named_lookup_share;
mod no_panic_lane;
mod options_e2e;
mod own_final_destination;
mod own_final_source_stamp;
mod parse_refusal;
mod per_call_trace;
mod probe_dead_verdict;
mod probe_isolation;
mod probe_late_answer_reading;
mod probe_not_ready_member;
mod probe_period;
mod probe_sent_by;
mod probe_slow_verdict;
mod rate_cap_spill;
mod receive_path_parse;
mod refused_invite_copies;
mod rfc_proxy_compliance;
mod select_failure_503;
mod self_gate_admission;
mod shard_e2e;
mod single_face_wire;
mod slow_worker_back_as_another_process;
mod slow_worker_routing;
mod stateless_final_response_contract;
mod surrogate_pair_display_name;
mod transit_only;
