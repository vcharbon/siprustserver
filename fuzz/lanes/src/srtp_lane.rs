//! The SRTP lane: a peer's packets through the two contexts of a session, and
//! a peer's SDES key parameters through their reader ([`case`]); a session of
//! each suite and key parameters of each form ([`seeds`]).

#[path = "../../../crates/srtp/tests/it/no_panic_lane/case.rs"]
pub mod case;
#[path = "../../../crates/srtp/tests/it/no_panic_lane/seeds.rs"]
pub mod seeds;
