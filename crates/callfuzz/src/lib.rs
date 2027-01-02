//! **callfuzz**: a seeded call-flow fuzzer over the actor engine.
//!
//! Each call draws from its own seed ([`call_seed`]: the run's seed hashed
//! with the call's token), so the calls of a run differ and one call's seed
//! replays it alone; a run reproduces whole only where its tokens repeat. A
//! drawn call is any compiled [`ActorCall`]; the
//! fuzzer changes it in RFC-legal ways only, unless the caller opts in:
//!
//! - [`perturb`]: the dimensions of [`dims::TABLE`], each at its rate, from
//!   its own stream, where the call admits it: jittered goal dwells (new
//!   crossings), hostile but legal INVITE headers under a size budget, drawn
//!   identity fields ([`identity`]: display names, name-addr and free-text
//!   headers, a preloaded `Route`, header name spellings), every character of
//!   a grammar slot on request ([`chars`]), INFOs with odd bodies, the offer in
//!   the INVITE or not and descriptions framed in multipart bodies
//!   ([`media`]), held answers, strays, late copies, re-attempts;
//! - [`hold_callees`] and the CANCEL dimension: a plain answering callee held,
//!   with drawn forks, 100rel and a winner that may never have rung, and a
//!   caller CANCEL at a drawn moment;
//! - [`draw_trains`]: per-fork provisional trains (RFC 3262 §3) interleaved
//!   across forks, PRACKs held, finals racing them;
//! - [`lost_message`]: the one message a call's network loses, on a lane that
//!   carries the draw's losses;
//! - [`FuzzWrap`]: all of the above over any [`ActorScenario`], under a
//!   [`Policy`] the caller supplies per shape.
//!
//! A call accepts the endings its draw allows: one that drew a caller CANCEL
//! accepts the CANCEL races ([`Branch::CANCEL_RACES`]), any other keeps the
//! scenario's own. The verdict is that ending (the record's
//! `producer_verdict`), the RFC audit, the reap and the records. [`seal`]
//! stamps the seed into each call's Call-ID and records the draw; [`draws`]
//! keeps a run's draws in its directory; [`join()`] joins a run's
//! `call-outcome.v1` records back to their draws. [`out`] is a run's output,
//! the same four files whatever lane ran it, and [`rerun`] runs one call of it
//! again, or reduces what the call drew. [`heard`] is what the parties
//! of its calls heard, where they carried audio.
//!
//! [`ActorCall`]: scenario_harness::actor::ActorCall
//! [`ActorScenario`]: scenario_harness::actor::ActorScenario
//! [`Branch::CANCEL_RACES`]: scenario_harness::actor::Branch::CANCEL_RACES

mod budget;
pub mod carried;
pub mod chars;
mod config;
mod contact;
mod copies;
pub mod dims;
pub mod draws;
pub mod failover;
mod gap;
pub mod heard;
pub mod held;
mod holds;
pub mod identity;
pub mod join;
mod lost;
pub mod media;
mod nat;
pub mod only;
pub mod out;
pub mod payload;
mod perturb;
mod quiet;
mod reattempt;
pub mod relayed_18x;
pub mod rerun;
mod rng;
pub mod stamp;
mod stray;
pub mod stretch;
pub mod switched;
pub mod tel;
pub mod train;
mod wrap;

pub use config::{FuzzConfig, Targets};
pub use dims::Dim;
pub use draws::{read_draws, write_draws, DRAWS};
pub use gap::Gap;
pub use held::{hold_callees, offer_100rel, CANCEL_AFTER_LOSS};
pub use join::{join, late_final, FaultCosts, Joined};
pub use lost::lost_message;
pub use only::Only;
pub use perturb::perturb;
pub use rng::{call_seed, stable_hash, Rng};
pub use stamp::{
    drawn, seal, seal_bounded, take_drawn, Drawn, Refusal, Requester, Unanswered, FINAL_BOUND,
};
pub use stretch::Stretch;
pub use train::draw_trains;
pub use wrap::{wrapped_id, wrapped_shapes, FuzzWrap, Policy};

#[cfg(test)]
mod tests;
