//! Every `sip-message` integration test, in one binary (ADR-0030): a test file
//! is a module here, and a file left directly in `tests/` is a second copy of
//! the dependency graph. Only an ADR-0030 X2 exception stays there.
//!
//! Select one (the workspace build `just test` made, no rebuild):
//! `cargo nextest run --workspace -E 'package(=sip-message) & binary(it)' <module>::`.

mod abnf_fuzz;
mod ack_2xx_from_invite;
mod ack_non_2xx_in_dialog;
mod asserted_identity;
mod compliance_matrix;
mod conformance;
mod contact_set;
mod dialog_contact;
mod draft_round_trip;
mod frozen_reads_as_its_datagram;
mod generated;
mod generators;
mod header_cardinality;
mod header_gate;
mod header_registry_typing;
mod header_round_trip;
mod host_grammar;
mod invalid_request;
mod lazy_headers;
mod line_endings;
mod method_case;
mod no_panic_lane;
mod one_line_reads;
mod parse_refusal;
mod parser;
mod parser_body_bound;
mod parser_extraction;
mod parser_fold;
mod parser_line_folding;
mod parser_response_totag;
mod parser_smoke;
mod reason_values_guard;
mod recorded_routes;
#[cfg(feature = "rvoip-oracle")]
mod rvoip_parity;
mod sdp_answer;
mod sdp_answer_exclusions;
mod sdp_equivalence_levels;
mod sdp_form;
mod sdp_layout_tie_break;
mod sdp_layout_transport;
mod sdp_offer_answer_grammar;
mod sdp_text_stated_once;
mod sdp_utils;
mod serializer_content_length;
mod sipfrag;
mod stored_image;
mod uri_equivalence;
mod uri_grammar;
mod via_lower_hops;
mod via_sent_by;
mod whitespace_guard;
mod write_line_safety;
