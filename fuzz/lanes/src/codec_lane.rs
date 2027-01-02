//! The coders' lane: a codec's decoder and encoder driven by bytes read as
//! the calls of a stream ([`case`]), and a whole stream of each codec
//! ([`seeds`]).

#[path = "../../../crates/media-codec/tests/it/no_panic_lane/case.rs"]
pub mod case;
#[path = "../../../crates/media-codec/tests/it/no_panic_lane/seeds.rs"]
pub mod seeds;
