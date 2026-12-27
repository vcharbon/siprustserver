//! **callfuzz-load**: the load generator with the call fuzzer in it, against
//! any SIP element that routes a call to the generator's callee.
//!
//! - [`cells`]: the shape [`cells::CELL_ID`], a generated cell a run may draw
//!   ([`cells::Filter`]), under everything [`callfuzz::FuzzWrap`] draws;
//! - [`product`]: the `callfuzz-loadgen` command, that shape and each shipped
//!   shape wrapped (`fz_<id>`), its flags and the run's draws;
//! - [`audio`]: what the parties of a cell call say and must hear;
//! - [`talking`]: that audio beside each cell call of a run, on real sockets;
//! - [`lateness`]: when the generator's own process did not run.
//!
//! The nth cell call of a run draws from the run seed and n alone: two
//! systems given one run seed and one rate get the same calls, and one seed
//! replays its call on either.

pub mod audio;
pub mod cells;
pub mod lateness;
pub mod product;
pub mod talking;
