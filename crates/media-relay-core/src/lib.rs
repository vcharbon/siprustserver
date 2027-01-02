//! media-relay-core — the arithmetic of a media relay, sans-IO.
//!
//! A **relay session** has two **sides**. Each side holds a local **port
//! pair** of an **interface**'s range (RTP on the even port, RTCP on the odd one,
//! RFC 3550 §11): the lowest pair never handed out there, else the pair released
//! longest ago. An interface is a name, an IP and a range; two may be on one IP,
//! their ranges apart, or hold the same numbers on two IPs, of one family or both.
//! The sides of a session are each on the one it was opened on. A datagram that arrives on one side's port leaves from the
//! other side's port of the same component, unchanged between two sides in the
//! clear: nothing of it decides where it goes, so any codec, SRTP and RTCP pass
//! alike. Its RTP header and its RTCP reports are read for the side's statistics alone
//! (`statistics`, `reports`).
//!
//! A side may be **secured** (`security`): the relay ends SRTP and SRTCP there
//! (RFC 3711), and the other side is in the clear or secured under keys of its
//! own. A datagram that arrives is opened before anything of it is believed,
//! and one that leaves is sealed at the instant it is sent, each in the
//! room its caller gives.
//!
//! A side hears its far party only from the **far address** its controller
//! states (the party's SDP): its RTP port only from the stated RTP address,
//! its RTCP port only from the stated RTCP address. It drops a datagram from
//! any other source, another port of the stated IP included, and before an
//! address is stated it hears no one (**strict source**). A datagram leaves
//! toward the other side's stated address. A changed far address takes
//! effect at the next datagram. An address that names no single party (one
//! of the relay's own, the unspecified one, multicast, broadcast, or any on
//! port 0) is refused when it is stated and never learned (`usable`); the
//! unspecified one stated for a side that carries nothing closes that side.
//! A party behind an address translator, whose source is not its stated address, is not heard, unless
//! its far address states its source **learned**: the side then holds a
//! source of each of its ports, admitted by a window of [`LEARNING_WINDOW`]
//! from each statement that changes its RTP address, its RTCP address or
//! its source, and sends the other side's datagrams there (`source`).
//!
//! A far address carries the **direction** its party states (RFC 3264
//! §6.1). The relay withholds RTP from a party whose direction receives
//! nothing (`sendonly`, `inactive`), counting it on the side it arrived on,
//! and sends it RTCP whatever its direction (RFC 3264 §5.1). What a party
//! sends against its own direction is forwarded as any other datagram.
//!
//! A silent session raises a [`Notice::Inactive`] each inactivity time and stays
//! until it is released.
//! A notice is due when the relay forwarded no datagram of the session, RTP
//! or RTCP, for the configured **inactivity** time. A datagram that arrives at the
//! instant the notice is due may be forwarded after the notice was raised:
//! the notice stands, and the datagram starts the inactivity time anew.
//!
//! Two states, neither of which reads the other. The [`Directory`] holds the
//! ranges: which session holds which pairs, and the pair the next side takes.
//! [`MediaSessions`] holds the media state of some sessions, and each
//! decides its datagrams by itself: whoever owns a port states its [`Place`]
//! with the datagram, so no port is looked up. A relay has one directory and
//! as many [`MediaSessions`] as it has media owners, a session in one of
//! them. Both take time as a [`std::time::Duration`] since an origin their
//! owner keeps, and answer with values; the owner does the IO.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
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
mod arrival;
mod behind;
mod config;
mod counters;
mod datagram;
mod direction;
mod directory;
mod facing;
mod followed;
mod ids;
mod inactivity;
mod inbound;
mod interface;
mod leaving;
mod numbering;
mod outbound;
mod ports;
mod remembered;
mod reports;
mod security;
mod session;
mod sessions;
mod source;
mod statistics;
mod usable;

pub use answers::{
    AllocateError, DropReason, ExpectFarError, FarChange, Notice, Release, Unsealed,
};
pub use arrival::{Arrival, Carried, Crossing, Forward};
pub use config::{ConfigError, RelayConfig};
pub use counters::{Flow, RelayCounters, SideCounters, Unseals};
pub use direction::Direction;
pub use directory::Directory;
pub use ids::{Component, InterfaceId, LocalPort, LocalPorts, Place, PortPair, SessionId, Side};
pub use inbound::{HEARD_KEYS, MAX_PARTY_KEYS, OVERLAP};
pub use interface::Interface;
pub use leaving::Leaving;
pub use numbering::RESTART_SILENCE;
pub use outbound::{PARTY_SOURCES, SENT_SOURCES};
pub use reports::{Reported, REPORTED_SOURCES};
pub use security::{FarKeys, OurKey, SideSecurity, MAX_SOURCES};
pub use session::{FarAddress, Learned, SessionReport, SideReport, Source};
pub use sessions::MediaSessions;
pub use source::LEARNING_WINDOW;
pub use statistics::{
    JitterFigures, Numbers, PayloadTypes, SideStatistics, StreamStatistics, FOLLOWED_SOURCES,
};
