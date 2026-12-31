//! The HA lab's front proxy and worker with peers on TCP and TLS:
//!
//! ```text
//!   alice ══TCP/TLS══ proxy ══link══ worker ══link══ proxy ══TCP/TLS══ bob
//! ```
//!
//! No variable of the stock runners states an outside address over connections (ADR-0090
//! §8): a host does in code. This is the lab's host. Its own settings are the `LAB_*`
//! variables of [`settings`]; all others are those of the stock runners.

pub mod certificates;
pub mod node;
pub mod proxy;
pub mod settings;
pub mod worker;
