//! media-relay-core — the arithmetic of a media relay, sans-IO.
//!
//! A **relay session** has two **sides**. Each side holds a local **port
//! pair** of the configured range (RTP on the even port, RTCP on the odd one,
//! RFC 3550 §11): the lowest pair never handed out, else the pair released
//! longest ago. A datagram that arrives on one side's port leaves from the
//! other side's port of the same component, unchanged: the relay reads no
//! byte of it, so any codec, SRTP and RTCP pass alike.
//!
//! A side hears its far party only from the **far address** its controller
//! states (the party's SDP): its RTP port only from the stated RTP address,
//! its RTCP port only from the stated RTCP address. It drops a datagram from
//! any other source, another port of the stated IP included, and before an
//! address is stated it hears no one (**strict source**). A datagram leaves
//! toward the other side's stated address. A changed far address takes
//! effect at the next datagram. A far address on one of the relay's own IPs,
//! which would send the relay's datagrams back into it, or on port 0, a
//! disabled stream (RFC 3264 §5.1), is refused. A party behind an address
//! translator, whose source is not its stated address, is not heard, unless
//! its far address states its source **learned**: the side then takes the
//! first source that sends to each of its ports after the statement, a
//! source at the stated address taking its place for [`LEARNING_WINDOW`]
//! after that, and holds it until a statement changes its RTP address, its
//! RTCP address or its source (one that keeps the three, such as a change
//! of direction alone, keeps every source taken); it sends the other side's
//! datagrams there (`source`).
//!
//! A far address carries the **direction** its party states (RFC 3264
//! §6.1). The relay withholds RTP from a party whose direction receives
//! nothing (`sendonly`, `inactive`), counting it on the side it arrived on,
//! and sends it RTCP whatever its direction (RFC 3264 §5.1). What a party
//! sends against its own direction is forwarded as any other datagram.
//!
//! A session raises one [`Notice::Inactive`] and stays until it is released.
//! A notice is due when the relay forwarded no datagram of the session, RTP
//! or RTCP, for the configured **inactivity** time. A datagram read at the
//! instant the notice is due may be forwarded after the notice was raised:
//! the notice stands, and the session is notified once.
//!
//! [`Relay`] is the state; its commands (`allocate`, `expect_far`, `release`,
//! `query`), its datagram entry (`on_datagram`) and its deadline
//! (`next_deadline`, `poll_inactivity`) take time as a [`std::time::Duration`]
//! since an origin the owner keeps, and answer with values. The owner does
//! the IO.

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

mod answers;
mod config;
mod counters;
mod datagram;
mod direction;
mod ids;
mod inactivity;
mod ports;
mod relay;
mod session;
mod source;

pub use answers::{AllocateError, DropReason, ExpectFarError, FarChange, Notice, Release, Verdict};
pub use config::{ConfigError, RelayConfig};
pub use counters::{Flow, RelayCounters, SideCounters};
pub use direction::Direction;
pub use ids::{Component, PortPair, SessionId, Side};
pub use relay::Relay;
pub use session::{FarAddress, Learned, SessionReport, SideReport, Source};
pub use source::LEARNING_WINDOW;
