//! The media relay's core (ADR-0093): commands, datagrams and advances of
//! the clock drawn from the input, the invariants read from the core's own
//! reports after each.

#![no_main]

use fuzz_lanes::on_lane_stack;
use fuzz_lanes::relay_lane::case;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = data.to_vec();
    on_lane_stack(move || {
        case::case(&data);
    });
});
