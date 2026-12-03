//! media-anchor's integration tests: anchored calls through a real B2BUA on
//! the paused clock and the recorded fabric.

mod admission;
mod altered_path;
mod basic_call;
mod capture;
mod core_slot;
mod discarded_turn;
mod early_media;
mod failover;
mod flows_fixture;
mod foreign_family;
mod forked;
mod forked_answer;
mod forked_cancel;
mod forked_cap;
mod forked_closed;
mod forked_failover;
mod forked_inside;
mod forked_property;
mod held_party;
mod hold;
mod kept_packet;
mod media_record;
mod media_variant;
mod open_bound;
mod origin_property;
mod owed_from_birth;
mod release;
mod reoffer;
mod retry_after_a_challenge;
mod rtcp_port;
mod scene;
mod session_gone;
mod session_names;
mod session_notice;
mod unasked;
