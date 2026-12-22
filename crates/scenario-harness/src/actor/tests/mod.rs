//! The actor substrate's pinned tests, grouped by concern: substrate/runner
//! basics, forking (C1/E3), provisional trains, CANCEL×200 racing (C2/E5), renegotiation (C4/C5),
//! deferred auth (§22.2), the dialog table's refusals, the ACK-body offer/answer decision, the Scripted
//! disposition (replay, CANCEL machinery, flow ordering), accepted deltas
//! (ADR-0024 §6), the typed responses a leg retains, the reception goals' body
//! expectation, the parked-request pick, and message templates.
//! Shared plan/template builders live in [`testkit`].

mod abandoned_reinvite;
mod auth;
mod body_expect;
mod body_from;
mod bye_refused;
mod cancel_race;
mod clean_end;
mod client_retransmit;
mod computed_answer;
mod delta_request;
mod delta_response;
mod dialog_refusal;
mod endings;
mod fork_glare;
mod fork_pracks;
mod forking;
mod future_size;
mod held;
mod held_answers;
mod info_and_bye_answers;
mod long_call_ping;
mod long_dwell;
mod offer_in_2xx;
mod outlives_call;
mod prack_refused;
mod rang;
mod re_ring;
mod refused_requests;
mod reinvite_ack_body;
mod reliable_give_up;
mod reliable_retransmit;
mod reneg;
mod renegotiation_gate;
mod request_pick;
mod script_flow;
mod scripted_cancel;
mod scripted_replay;
mod substrate;
mod template_request;
mod template_respond;
mod testkit;
mod trains;
mod typed_retention;
mod unknown_extension;
mod unprocessable_body;
mod unsent;
mod won_invite;
