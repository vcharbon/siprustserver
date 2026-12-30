//! SIP messages over connections (RFC 3261 §18): a stream listener bound as a
//! [`UdpEndpoint`](crate::UdpEndpoint), so a consumer reads and sends whole
//! messages by address whatever carries them.
//!
//! The endpoint ([`StreamEndpoint`]) splits, bounds, queues and names the
//! connections; the bytes come from a [`ByteStreams`]: TCP sockets
//! ([`TcpStreams`]) or a test's network, and where the listener states a
//! [`Securing`], through it.
//!
//! The end of a connection is counted and told to nobody: what was lost with
//! it is caught by the timers of whoever waits for an answer.
//!
//! A consumer pulls: a connection whose messages it does not take is no longer
//! read, and its peer is slowed by the transport.

mod bytes;
mod connection;
mod counters;
mod dialling;
mod dials;
mod door;
mod endpoint;
mod idle;
mod inbound;
mod keeping;
mod limits;
pub mod open_files;
mod outbox;
mod rate;
mod secure;
mod securings;
mod table;
mod tcp;
mod zone;

pub use bytes::{ByteDuplex, ByteListener, ByteStream, ByteStreams, CountedStream};
pub use counters::{CloseReason, StreamCounters};
pub(crate) use dialling::is_silence;
pub use dials::DialLimits;
pub(crate) use door::Site;
pub use door::{site_of, DoorLimits, TurnedAway};
pub(crate) use endpoint::ANSWER;
pub use endpoint::{canonical, StreamEndpoint, StreamWatch};
pub use inbound::QueuePlace;
pub use limits::{BindStreamOpts, StreamLimits};
pub use rate::Rate;
pub(crate) use rate::Rates;
pub use secure::{
    BadPeerName, Ends, Insecure, PeerCertificate, PeerIdentity, PeerName, Secured, Securing,
    TlsVersion, Unfit,
};
pub(crate) use secure::{PeerKey, PeerKeys};
pub use tcp::TcpStreams;
pub use zone::{TrustZone, TrustZoneOf};
