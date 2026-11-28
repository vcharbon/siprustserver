//! The relay of a routed datagram to the worker that holds its call
//! (ADR-0047 D1). A backup that hears a call's primary on its Backup flow
//! forwards a datagram a front proxy routed to it for that call, unchanged,
//! to the primary's SIP address, inside an envelope ([`envelope`]) that names
//! the primary, the datagram's original source and a signature under the
//! cluster key. The primary takes the datagram out ([`Unwrapping`]) as
//! received from that source, so RFC 3261 §18.2.1 `received` and RFC 3581
//! `rport` read the original sender, and answers along the top Via.
//!
//! One hop at most: a worker relays only a datagram of a call another worker
//! holds, to that worker, and an envelope is taken only by the worker it
//! names, which holds the call and relays none of it.

pub mod envelope;
mod unwrapping;

pub use unwrapping::Unwrapping;
