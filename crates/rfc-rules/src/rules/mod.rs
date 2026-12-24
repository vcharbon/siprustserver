//! The rule bodies. One file per obligation family; a family's rules share
//! one wire walk and are consumed side by side. A walk more than one FAMILY
//! reads lives in its own module (`authorship`, `branch`, `sent_by`,
//! `sides`, `subscription_reading`)
//! rather than in one family's file — no rule file owns another's reading.

mod authorship;
mod branch;
mod charge;
mod readings;
mod sent_by;
mod sides;
mod subscription_reading;

pub mod ack;
pub mod cancel;
pub mod capability;
pub mod correlation;
pub mod cseq;
pub mod dialog;
pub mod final_response;
pub mod info;
pub mod offer_answer;
pub mod prack;
pub mod proxy;
pub mod register;
pub mod reinvite;
pub mod retransmit;
pub mod session_timer;
pub mod subscription;
pub mod via;
pub mod wellformed;

pub use subscription_reading::ENDING_FINALS;

pub(crate) use readings::Readings;

use crate::registry::Rule;
use crate::verdict::Finding;
use crate::wire::WireView;

/// T1 at its default (RFC 3261 §17, Table 4), microseconds: the round-trip
/// estimate the other timers scale, and the bound on "at once".
pub(crate) const T1_US: u64 = 500_000;

/// T4 over UDP (RFC 3261 §17, Table 4), microseconds: a message's longest
/// stay in the network, Timer I.
pub(crate) const T4_US: u64 = 5_000_000;

/// 64·T1 over UDP at the default T1 (RFC 3261 §17, Table 4), microseconds:
/// Timers B, F, H and J, and the 2xx retransmission envelope (§13.3.1.4).
pub const T1_64_US: u64 = 64 * T1_US;

/// One tick of the harness clock, microseconds: two messages reaching one
/// endpoint less than this apart may be one instant to it, the later queued
/// behind the earlier before it could act on that one.
pub const SAME_INSTANT_US: u64 = 10_000;

/// One RFC obligation, decided off the wire. `eval` returns EVERY occasion —
/// violated, compliant and undecidable alike — so the population contract
/// `hits ⊆ decided ⊆ occasions` is the caller's to fold, never to reconstruct.
/// Its id is the one its family's `rules!` row gives it.
pub trait Obligation: Send + Sync {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding>;
}

/// Every family's rule table: the registry reads the rules off these.
pub(crate) const FAMILIES: &[&[Rule]] = &[
    ack::RULES,
    cancel::RULES,
    capability::RULES,
    correlation::RULES,
    cseq::RULES,
    dialog::RULES,
    final_response::RULES,
    info::RULES,
    offer_answer::RULES,
    prack::RULES,
    proxy::RULES,
    register::RULES,
    reinvite::RULES,
    retransmit::RULES,
    session_timer::RULES,
    subscription::RULES,
    via::RULES,
    wellformed::RULES,
];
