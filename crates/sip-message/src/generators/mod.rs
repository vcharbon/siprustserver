//! Pure, correct-by-default SIP message constructors. Every returned
//! [`SipRequest`](crate::types::SipRequest) /
//! [`SipResponse`](crate::types::SipResponse) is immediately sendable: no
//! sentinels, no post-processing; Call-ID, branch, tag, local address and
//! CSeq are arguments, never side effects. Reading *existing* messages does
//! NOT live here — that is the typed read surface on the message itself;
//! lenient raw scanning is `crate::sniff`.
//!
//! Each generator is a recipe over a [`Draft`](crate::draft::Draft): it knows
//! the dialog rules — CSeq stepping, route-set application, tag placement — and
//! leaves the wire bytes to one render at freeze, so a built message carries a
//! real image and is read back exactly like a parsed one. Every header input is
//! a typed value ([`Via`](crate::header::Via),
//! [`From`](crate::header::From), …) or — where the RFC makes the header an
//! echo of bytes the caller already holds — a draft
//! [`Entry`](crate::draft::Entry); no `Generate*Opts` field names a header as
//! text, so nothing reaches the wire through a re-parse.
//!
//! Concern map:
//!   - [`spec`] — non-header input shapes (dialog / INVITE-txn views)
//!   - [`methods`] — admissible-method views
//!   - [`capabilities`] — the advertised Allow/Supported/Accept set
//!   - [`contact_policy`] — where the stack states its own Contact
//!   - [`out_of_dialog`] — initial INVITE / one-shot requests (§8.1.1)
//!   - [`in_dialog`] — in-dialog requests + route-set computation (§12.2.1.1)
//!   - [`ack`] — ACK for 2xx (§13.2.2.4) and for non-2xx finals (§17.1.1.3)
//!   - [`bye`] — BYE of a dialog a 2xx created that nothing above holds (§15.1.1)
//!   - [`cancel`] — CANCEL of an outstanding INVITE (§9.1)
//!   - [`unheld`] — what a UAC owes a final to an INVITE it holds no record
//!     of: the ACK and BYE of a 2xx, the ACK of a non-2xx (§13.2.2.4, §17.1.1.3)
//!   - [`response`] — UAS responses echoing the request (§8.2.6.2)
//!   - [`invalid_request`] — the stateless 400, 415 or 505 to a request the
//!     parser refused
//!   - [`relay`] — B2BUA relay transparency + rebuilt responses (§16.6)

mod emit;
mod error;

pub mod ack;
pub mod bye;
pub mod cancel;
pub mod capabilities;
pub mod carried_lines;
pub mod contact_policy;
pub mod in_dialog;
pub mod invalid_request;
pub mod methods;
pub mod out_of_dialog;
pub mod relay;
pub mod relay_policy;
pub mod response;
pub mod session_timer;
pub mod spec;
pub mod unheld;

pub use ack::{
    generate_ack_for_2xx, generate_ack_for_2xx_from_invite, generate_ack_for_non_2xx,
    generate_ack_for_non_2xx_in_dialog, GenerateAckFor2xxOpts,
};
pub use bye::generate_bye_for_2xx_from_invite;
pub use cancel::generate_cancel;
pub use capabilities::{
    admitted_on, serves_method, withholds_option_tag, CapabilitySet, B2BUA_ACCEPT, B2BUA_ALLOW,
    B2BUA_SUPPORTED, WITHHELD_OPTION_TAGS,
};
pub use carried_lines::{advertisement_lines, body_and_advertisement_lines};
pub use contact_policy::{
    request_states_contact, response_names_retry_targets, response_states_contact,
    response_states_own_contact, retain_retry_targets_for, retry_targets,
};
pub use error::GenerateError;
pub use in_dialog::{
    generate_in_dialog_request, in_dialog_request_uri, GenerateInDialogRequestOpts, InDialogResult,
};
pub use invalid_request::generate_invalid_request;
pub use methods::{InDialogMethod, OutOfDialogMethod};
pub use out_of_dialog::{generate_out_of_dialog_request, GenerateOutOfDialogRequestOpts};
pub use relay::{
    asserts_identity, body_descriptors, body_media_type, challenge_less_as_forbidden,
    conceals_identity, describes_body, generate_relayed_response, relayable, relayable_from,
    relayable_headers, relayable_request_headers, stated_timestamp, states_send_time,
    timestamp_value, GenerateRelayedResponseOpts, IdentityPrivacy, RelayScope, RelayTarget,
    SourceBody, SourceMoment, ASSERTED_IDENTITY,
};
pub use relay_policy::{
    MessageClass, RelayDirection, RelayDrop, RelayPolicy, RelaySituation, RelayedMessage,
};
pub use response::{delayed_trying_timestamp, generate_response, GenerateResponseOpts};
pub use session_timer::{
    interval_floor, interval_too_small, interval_under, min_se, names_session_timer,
    offer_session_timer, offers_session_timer, raise_to_interval_floor, require_session_timer,
    session_interval, session_refresher, state_session_timer, withdraw_session_timer, Refresher,
    SessionTimerLines, MIN_SESSION_INTERVAL,
};
pub use spec::{InviteClientTransactionHandle, StackDialog};
pub use unheld::{
    generate_ack_for_unheld_2xx, generate_ack_for_unheld_non_2xx, generate_bye_for_unheld_2xx,
};
