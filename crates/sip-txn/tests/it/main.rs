//! Every `sip-txn` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=sip-txn) & binary(it)' <module>::`.

// Shared fixtures, reached from a test module as `crate::common::…`.
mod common;

mod absorb_100;
mod accepted;
mod accepted_client;
mod arrival_behind_the_queue;
mod arrival_to_the_nanosecond;
mod attach;
mod bounded_queue;
mod branch_case;
mod branch_collision;
mod call_id_budget;
mod cancel_after_final;
mod cancel_hold;
mod cancel_ladder;
mod cancel_off_branch;
mod cancel_on_evict;
mod cancel_retransmit;
mod cancelled_reinvite;
mod copy_schedule;
mod cut_cancel;
mod cut_cancel_twice;
mod cut_probed;
mod cut_turn;
mod cut_turns;
mod first_provisional;
mod flooded_owner;
mod fsm;
mod handles;
mod held_ack;
mod held_cancel;
mod homes;
mod hop_alive;
mod invite_give_up;
mod keepalive_lane;
mod late_cancel_hold;
mod leave;
mod lifetime;
mod long_ring_holds;
mod new_call_gate;
mod no_panic_lane;
mod opened_at;
mod orphan_bye;
mod owner_pulse;
mod parse_refusal;
mod parse_refusal_log;
mod parser_panic;
mod provisional_after_non_2xx_final;
mod refusal_ack;
mod reliable;
mod relinquish;
mod relinquish_unanswered;
mod repeated_non_invite_final;
mod request_back_to_sender;
mod response_destination;
mod response_leaves_as_its_image;
mod secured;
mod seed;
mod seed_non_invite;
mod seed_occupant;
mod seed_provisional;
mod seed_rejected;
mod seed_timer_b;
mod settled_non_invite;
mod shared_refusals;
mod slow_poll;
mod stateless_answer;
mod stateless_options;
mod stream_gate;
mod timer_burst;
mod to_tag_binding;
mod unanswered;
mod unattributed;
mod unattributed_lane;
mod unowed_2xx;
mod unreached;
mod unrepeated;
mod wheel_range;
