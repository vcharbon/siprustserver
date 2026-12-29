//! The link of a front proxy and a worker: one TCP connection between the two nodes that
//! carries the SIP messages of every peer the proxy holds a connection of (RFC 3261 §16,
//! §18.3), each stating whose it is in a header of the two ([`CameOn`], [`GoesTo`]).
//! Whether a worker takes calls is what the health probe says; the link is open or not.

mod end;
mod endpoint;
mod facts;
pub mod families;
mod holder;
mod limits;
mod line;
mod outbox;
mod proxy;
mod told;
mod word;
mod worker;

pub use end::LinkCounters;
pub use facts::{CameOn, GoesTo, OfTheLink, Outside};
pub use limits::LinkLimits;
pub use proxy::{ProxyLinks, ProxyLinksOpts};
pub use worker::{doors, MayBeProxy, WorkerLinks, WorkerLinksOpts};
