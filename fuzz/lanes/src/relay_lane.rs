//! The media relay's lane: its core driven by bytes read as commands,
//! datagrams and advances of the clock ([`case`]), on the test tree's
//! composition of the core ([`relay`]).

#[path = "../../../crates/media-relay-core/tests/it/relay_lane/case.rs"]
pub mod case;
#[allow(dead_code)]
#[path = "../../../crates/media-relay-core/tests/it/relay.rs"]
mod relay;
