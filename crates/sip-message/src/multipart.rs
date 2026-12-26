//! Multipart bodies (RFC 2045, RFC 2046 §5.1), both directions, through one
//! value: a [`Multipart`] exists only once a body has read under every rule
//! at every nesting level ([`Multipart::read`]). Every reader here is a view
//! of it, and a body that does not read holds no parts and no description,
//! and lies outside every part. Every writer ([`compose`](fn@compose),
//! [`attach`](fn@attach), [`detach`](fn@detach)) checks
//! its drafts as parts ([`Part`]'s `TryFrom<&MultipartPart>`), frames them,
//! and reads the bytes back to the same parts before they leave.
//!
//! Three properties the callers depend on:
//!
//! - **A part's payload rides byte-exact.** The framing adds the delimiter's
//!   own CRLF and never a byte of the content, so a read part recomposes to
//!   the same bytes.
//! - **The boundary is derived from the parts.** A body composed twice from the
//!   same parts frames identically, so a replay is reproducible; the derived
//!   boundary has one length, 25 of RFC 2046 §5.1.1's 70 characters, and no
//!   part holds it, in its head or its payload, in any case.
//! - **What is written reads back.** A part header line is a `token` name and
//!   a value the part-field check passes, or the part is refused, never
//!   framed; and a framed body that does not read back to its parts is never
//!   returned, a restated description's included ([`DescriptionAt`]).
//!
//! A part head speaks MIME, not SIP: its field names are
//! compared in full, and a SIP compact form there is an opaque field. A
//! message's entity headers are SIP's, compact forms counted
//! ([`is_entity_header`]).

#![deny(clippy::arithmetic_side_effects)]

mod attach;
pub use attach::{attach, Attached};

mod boundary;
pub use boundary::Boundary;

pub(crate) mod coding;

mod compose;
pub use compose::{compose, Composed, MultipartError};

mod detach;
pub use detach::detach;
#[cfg(test)]
mod detach_tests;

mod description;

mod disposition;
pub(crate) use disposition::unserved_required;

mod draft;
pub use draft::MultipartPart;

mod entity;
pub use entity::{PartField, PartHead};

mod entity_headers;
pub use entity_headers::is_entity_header;

mod framing;

mod located;
pub use located::{decompose, LocatedPart};

mod message;
pub(crate) use message::message_sdp_range;
pub use message::{description_at, description_entity, entity_parts, head_sdp_range, sdp_range};

mod mime_names;
pub use mime_names::SingleField;

mod part_lines;

mod refusal;
pub use refusal::{DelimiterFault, MultipartRefusal};

mod restated;
pub use restated::DescriptionAt;

mod value;
pub use value::{Multipart, Part};

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests;
