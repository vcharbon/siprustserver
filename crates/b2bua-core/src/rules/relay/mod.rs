//! Relay primitives. Unlike a transparent proxy, the B2BUA *regenerates*
//! messages on the peer leg's own transaction/dialog (back-to-back UAs): a
//! response from bob is rebuilt as a fresh response on alice's INVITE server
//! transaction (stable a-facing To-tag), and an in-dialog request is rebuilt on
//! the peer dialog. This keeps the two dialogs independent (their tags, CSeq
//! spaces and Contacts are the B2BUA's own), which is the whole point of a
//! B2BUA. One module per concern:
//!
//! - `originate` — [`build_b_leg_on`], the single mint point for every leg the
//!   B2BUA originates (the callee leg and the REFER transfer leg)
//! - `a_leg_response` — the UAS response minted on the a-leg's INVITE
//! - `ack` — the ACK-for-2xx on a b-leg dialog
//! - `egress` — outbound routing policy (loose routes, front-proxy bootstrap)
//! - `passthrough` — the §16.6 transparency sets + RSeq ownership
//! - `advert` — the capability advertisement (`Allow`/`Supported`) stamp
//! - `address` — decision-supplied address reading and its refusal
//! - `identity` — the B2BUA's own per-leg Via/Contact
//! - `dialog` — reading the `call` crate's text-typed dialog state back
//! - `body` — the media type describing a body this stack emits
//! - `failure_ext` — the relayed-failure-headers `Call.ext` slot
//! - `sdp_session` — each dialog's one session across description authors
//! - `owned_origin` — the origin this stack owns on a leg, where it owns one
//! - `refresh_offer` — what a refresh of a session offers again (ADR-0094)
//! - `sdp_role` — a description's role in its exchange, from the message it
//!   rides
//! - `session_timer` — which minted requests carry the RFC 4028 negotiation
//! - `provisional_withhold` — the call's own withhold on relayed provisionals
//! - `unbuilt` — the record of a message this stack could not build
//!
//! Header/message *extraction* does NOT live here — see `sip-message`.

mod a_leg_invite;
mod a_leg_response;
mod ack;
mod address;
mod advert;
pub(crate) mod body;
mod call_id;
mod cancelled_final;
mod dialled_head;
mod dialog;
mod egress;
mod failure_ext;
mod held_description;
mod home;
mod identity;
mod identity_line;
mod leaving;
mod option_tags;
mod originate;
mod owed_answer;
mod owned_origin;
mod passthrough;
mod past_bound;
mod provisional_withhold;
mod refer_id;
mod refresh_offer;
mod repeat;
mod sdp_dialogs;
mod sdp_role;
mod sdp_session;
mod session_timer;
mod stated_text;
mod stated_versions;
mod unbuilt;

#[cfg(test)]
mod call_id_tests;
#[cfg(test)]
mod contact_tests;
#[cfg(test)]
mod described_body_growth_tests;
#[cfg(test)]
mod home_tests;
#[cfg(test)]
mod identity_tests;
#[cfg(test)]
mod originate_charging_tests;
#[cfg(test)]
mod originate_line_safety_tests;
#[cfg(test)]
mod originate_tests;
#[cfg(test)]
mod originate_typing_tests;
#[cfg(test)]
mod stated_text_tests;

// Originating a leg + answering/acknowledging on an existing one.
pub use a_leg_invite::{caller_invite, note_unrebuilt, rebuild_a_leg_invite};
pub use a_leg_response::{provisional_after_final, response_to_a_leg};
pub use ack::{ack_b_leg, ack_lost_non_2xx};
pub(crate) use ack::{
    acked_invite, acked_invite_carries_offer, acked_invite_cseq, dialled_invite_carries_offer,
};
pub use cancelled_final::cancelled_final;
pub(crate) use dialled_head::{head_bound, held_to_first_ingress};
pub(crate) use option_tags::{apply_withheld_option_tags, offers_100rel, requires_100rel};
#[cfg(any(test, feature = "testkit"))]
pub use originate::build_b_leg;
pub use originate::build_b_leg_on;
pub(crate) use originate::{decided_sets, dialling_invite};
pub use owed_answer::owe_ack_of_untaken_2xx;
pub(crate) use owed_answer::{
    ack_answer_on_leg, answer_left_out, bare_ack_owed, invite_carried_offer, offer_deferred_to_ack,
    offer_of_2xx, offer_owed_in_ack, offered_reliably, owe_answer_in_ack, owe_answer_in_own_ack,
    owes_bare_ack,
};
pub(crate) use refer_id::restate_refer_id;
pub(crate) use repeat::{
    copy_of_acked_failure, copy_of_earlier_2xx, copy_of_kept_earlier_2xx, copy_of_taken_2xx,
    count_copy, kept_earlier_ack, re_ack, re_ack_earlier_owed, re_ack_owed, retransmitted_2xx,
    CountedCopy,
};
pub(crate) use session_timer::{settle_session_timer, TIMER};
pub(crate) use stated_text::{
    admitted, authored_lines, set_lines, writable_lines, writable_status, writable_tag, Statements,
};
pub(crate) use unbuilt::unbuilt;

// One session per dialog, whoever authored the description (RFC 3264 §8).
pub(crate) use held_description::note_offer_settled;
pub use owned_origin::{
    next_owned_origin_on, own_dialled_invite, own_on_dialog, own_on_released_dialog,
    state_leg_origin, ORIGIN_EXT,
};
pub(crate) use refresh_offer::{answered_again, changes_nothing, held_by_peer, offered_again};
pub use sdp_dialogs::{
    adopt_answered_caller_dialog, adopt_confirmed_dialog, composed_on_dialog, described_by_another,
    holds_anothers_other, in_dialog_session, next_origin_in_dialog, next_origin_on,
    sent_reinvite_origins,
};
pub(crate) use sdp_role::{offers_in, rides_an_exchange, Part};
pub use sdp_role::{Carried, Rides};
pub use sdp_session::{
    continue_from_retired, continue_on_leg, note_request, offer_crossed, opened, Author, Leaving,
};

pub use stated_versions::note_stated;

// Wire routing for what those emit.
pub use egress::{apply_b_leg_egress, leg_egress_dest, outbound_proxy_route_set, route_past_front};

// Transparency + advertisement across the back-to-back UA.
pub use advert::{stamp_advertisement, stamp_options_advertisement};
pub use b2bua_sdk::provisional::reliable_rseq;
pub use passthrough::{
    own_the_rseq, relay_response_passthrough_headers, strip_reliability, toward_leg,
};
pub use provisional_withhold::withhold_from_relayed_provisional;

// Reading text back into typed values (decision fields, dialog state, bodies).
pub use address::{redirect_contact, UnreadableAddress};
pub use body::{
    body_making_no_offer, carries_sdp, describe_body, description_in, description_of, media_type,
    mints_offer, sdp, with_description, without_description, without_description_in,
};
pub(crate) use dialog::shown_tag_of;
pub use dialog::{received_on, target_dest, to_gen_dialog, uas_addresses, wire_cseq};
pub use identity_line::{dialled_from_line, dialled_to_line};
pub use past_bound::PastBound;

// The relayed-failure-headers Call.ext slot.
pub use failure_ext::{
    failure_headers_ext, is_core_reserved_ext, relayed_failure_headers, RELAYED_FAILURE_HEADERS_EXT,
};

// The B2BUA's own per-leg identity.
pub use home::{dialled_home, leg_home, named_home, StatedHome, UnknownHome};
pub use identity::{
    allocate_leg_contact_on, dialling_via_on, leg_contact, leg_via_on, CallMarks, ContactMarks,
    RequestFacts,
};
