//! Every `scenario-harness` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=scenario-harness) & binary(it)' <module>::`.

mod ack_obligation;
mod ack_typed_body;
mod actor_plan_deviations;
mod advance_settles;
mod alice_calls_bob;
mod any_method_prack_update;
mod bind_at_port_zero;
mod callee_group;
mod client_txn_match;
mod decoration;
mod deviations;
mod dialog_table;
mod early_dialogs;
mod echo_party;
mod failure_output;
mod finish_pairings;
mod finish_settles;
mod fluent_dialog;
mod fork_route_set;
mod harness_log_capture;
mod http_exchanges;
mod load_dialog_judges;
mod media_call;
mod media_call_end;
mod media_exchanges;
mod media_judgement;
mod media_outside_run;
mod media_plane;
mod media_player;
mod media_quality;
mod media_rules;
mod media_secured;
mod media_translated;
mod non_2xx_ack_hop;
mod over_connections;
mod presentation;
mod proxy_record_route;
mod response_destination_gate;
mod rport_echo_gate;
mod scenario_verdict;
mod shared_endpoint;
mod snapshot_report;
mod template_emission;
mod template_header_block;
mod timed_dialog;
mod tolerated_ack;
mod waivers;
