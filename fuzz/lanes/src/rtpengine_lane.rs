//! The NG reply lane of rtpengine's control protocol: the frame, the
//! decoder and every typed reply over a relay's datagram ([`case`]) and one
//! datagram per reply a port reads ([`seeds`]); the callback lane: the
//! relay's callback body read by its frame, and its seeds ([`callback`]).

#[path = "../../../crates/rtpengine-ng/tests/it/no_panic_lane/callback.rs"]
pub mod callback;
#[path = "../../../crates/rtpengine-ng/tests/it/no_panic_lane/case.rs"]
pub mod case;
#[path = "../../../crates/rtpengine-ng/tests/it/no_panic_lane/seeds.rs"]
pub mod seeds;
