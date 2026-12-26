//! The link of a front proxy and a worker: one connection between the two nodes that
//! carries the messages of every peer the proxy holds a connection of (RFC 3261 §16,
//! §18), each in an envelope that says whose it is ([`Facts`]).

mod end;
mod endpoint;
mod envelope;
mod fields;
mod line;
mod proxy;
mod worker;

pub use end::{LinkCounters, LinkLimits};
pub use envelope::{
    BadEnvelope, CameOn, Facts, GoesTo, Greeting, Head, Outside, Welcome, HEAD_BYTES,
};
pub use proxy::{ProxyLinks, ProxyLinksOpts};
pub use worker::{MayBeProxy, WorkerLinks, WorkerLinksOpts};
