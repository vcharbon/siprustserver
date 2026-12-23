//! SIP messages over connections (RFC 3261 §18): a stream listener bound as a
//! [`UdpEndpoint`](crate::UdpEndpoint), so a consumer reads and sends whole
//! messages by address whatever carries them.
//!
//! The endpoint ([`StreamEndpoint`]) splits, bounds, queues and names the
//! connections; the bytes come from a [`ByteStreams`]: TCP sockets
//! ([`TcpStreams`]) or a test's network.
//!
//! The end of a connection is counted and told to nobody: what was lost with
//! it is caught by the timers of whoever waits for an answer.
//!
//! A consumer pulls: a connection whose messages it does not take is no longer
//! read, and its peer is slowed by the transport.

mod bytes;
mod connection;
mod counters;
mod endpoint;
mod inbound;
mod limits;
mod outbox;
mod table;
mod tcp;

pub use bytes::{ByteDuplex, ByteListener, ByteStream, ByteStreams};
pub use counters::{CloseReason, StreamCounters};
pub use endpoint::{StreamEndpoint, StreamWatch};
pub use inbound::QueuePlace;
pub use limits::{BindStreamOpts, StreamLimits};
pub use tcp::TcpStreams;
