//! sip-message — the pure SIP message layer: parse / serialize /
//! strict-validate plus read/rewrite helpers. No async, no I/O, no clock —
//! a pure leaf crate.
//!
//! This is the ONLY crate that extracts SIP headers/messages. Parsed-header
//! access: the typed read surface on [`SipRequest`] / [`SipResponse`]
//! ([`header`] values, [`HeaderName`]); construction: [`draft`] and
//! [`generators`]. Tooling only, behind the `sniff` feature: lenient
//! raw-datagram scanning (`sniff`), pre-parse classifiers (`preparse`) and
//! the document form of a datagram (`payload`).

// The panic set at deny outside test code (ADR-0051 §3).
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::iter_over_hash_type,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

mod access;
mod base64_text;
pub mod capture;
pub mod char_class;
mod checked;
mod control_bytes;
mod cursor;
pub use cursor::NoProgress;
pub mod draft;
pub mod error;
#[cfg(feature = "media")]
pub mod head_keys;
pub mod header;
pub mod header_table;
pub mod method;
pub mod parser;
pub mod sip_str;
pub mod status;
pub mod stream;
pub mod types;

pub mod datagram;
pub mod dead_notice;
pub mod deviation;
mod digest;
pub use digest::body_digest;
#[cfg(any(feature = "media", feature = "sniff"))]
pub mod early_media;
pub mod emergency;
pub mod exchange;
pub mod generators;
pub mod hops;
pub mod info_package;
pub mod ip_literal;
pub mod mscml;
pub mod multipart;
pub mod option_tags;
pub mod origin_text;
pub mod outside;
pub mod param_codec;
#[cfg(feature = "sniff")]
pub mod payload;
#[cfg(feature = "sniff")]
pub mod preparse;
pub mod probe_signature;
pub mod projection;
#[cfg(feature = "media")]
pub mod rebodied;
pub mod received;
pub mod refer_to;
pub mod remote_target;
pub mod sdp;
#[cfg(any(feature = "media", feature = "sniff"))]
mod sdp_address;
#[cfg(feature = "media")]
pub mod sdp_anchor;
pub mod sdp_answer;
mod sdp_bound;
#[cfg(feature = "media")]
pub mod sdp_codecs;
mod sdp_connection;
pub mod sdp_diff;
pub mod sdp_doc;
pub mod sdp_form;
pub mod sdp_layout;
mod sdp_octets;
#[cfg(feature = "media")]
pub mod sdp_sealed;
#[cfg(feature = "media")]
pub mod sdp_secure;
pub mod sdp_session;
#[cfg(feature = "sniff")]
pub mod sdp_stream;
pub mod sdp_text;
#[cfg(feature = "media")]
pub mod sdp_webrtc;
pub mod serializer;
pub mod sipfrag;
pub mod site;
#[cfg(feature = "sniff")]
pub mod sniff;
pub mod trace_sample;
pub mod transport;
pub mod via_extension;
mod whitespace;
pub mod worker_report;
pub mod write_check;

/// The body and image type the public surface hands out and takes back.
pub use bytes::Bytes;
pub use deviation::{
    Automatic, AutomaticHold, CseqDeviation, CseqOp, CseqOpAt, CseqPattern, DelayedAutomatic,
    DeviationError,
};
/// The direction a provisional's `P-Early-Media` lets early media flow (RFC 5009).
#[cfg(any(feature = "media", feature = "sniff"))]
pub use early_media::early_media;
pub use error::{RefusalAnswer, SipParseError};
/// Header identity and the one ownership table (ADR-0025).
pub use header::{canonical_header_items, header_forms_equivalent, HeaderClass, HeaderName};
pub use method::Method;
pub use multipart::{
    attach as attach_parts, compose as compose_multipart, decompose as decompose_multipart,
    description_at, description_entity, detach as detach_description, entity_parts, head_sdp_range,
    is_entity_header, sdp_range, Composed, DescriptionAt, LocatedPart, MultipartPart,
};
/// RFC 3261 §7.3.3 compact-form expansion, probed one name at a time.
pub use parser::custom::compact_forms::compact_form_canonical;
pub use parser::custom::partial::RequestPartial;
pub use parser::custom::start_line::{is_status_code, is_written_response};
pub use parser::custom::{hydrate_request, CustomParser};
pub use parser::{
    header_line_length, read_stored, Exemption, Exemptions, FirstIngressBound, Framing, SipParser,
    SipParserLimits, ToolReading,
};
pub use projection::HeaderProjection;
pub use sdp::{
    build_held_sdp_from_profile, extract_codec_profile, rewrite_connection_and_ports,
    sdp_origin_address, sdp_session_id, validate_sdp_body, BuildHeldSdpOptions, CodecProfile,
    SdpValidationError,
};
/// A description moved onto a media relay's address, and where its author receives.
#[cfg(feature = "media")]
pub use sdp_anchor::{
    anchor_description, anchored_media_line, anchored_stream, AnchoredStream, StreamAddress,
};
/// Answers composed on a party's behalf out of its own earlier description (RFC 3264 §6).
pub use sdp_answer::{
    answer_direction, answer_from_own, answer_from_own_agreeing, answer_reoffer_both_ways,
    answers_as_it_stands, has_live_stream, reject_offer, BothWays, FormatPreference,
};
pub use sdp_bound::{DescriptionBound, PastDescription};
pub use sdp_diff::sdp_media_equivalent;
/// The session description read as a document — the only home for SDP grammar.
pub use sdp_doc::{
    canonical_rtpmap, direction_of, extract_cryptos, extract_direction, extract_fmtps,
    extract_format_list, extract_rtpmaps, is_non_zero_int_or_real, media_line, parse_origin,
    parse_origin_value, parse_sdp_body, ptime_value, stated_direction, MediaLine, SdpDirection,
    SdpDoc, SdpOrigin,
};
/// A description serialized by the stack itself: canonical attribute order,
/// the direction always stated.
pub use sdp_form::canonical_form;
/// One party's session across a dialog whose description author changes (RFC 3264 §8):
/// it cuts a description at its `m=` lines byte for byte and reads every value
/// through `sdp_doc`.
pub use sdp_layout::{answer_layout, held_layout, Layout};
pub use sdp_session::{
    in_author_order, owned_origin, restate, stamp_session, under_origin, AuthorOrdered, OriginLine,
    Placement, Restated, StatedSession, Undescribed,
};
pub use serializer::{message_summary, serialize, sip_summary};
pub use sip_str::{SharedText, SipStr};
pub use transport::Transport;
pub use types::{
    ContactSet, CoreHeaders, InDialogRequest, InviteRequest, MessageCore, NonEmpty, NotInDialog,
    OptionalHeaders, SipHeader, SipMessage, SipRequest, SipResponse, SipResponseTagged,
};
