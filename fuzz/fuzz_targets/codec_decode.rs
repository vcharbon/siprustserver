//! A codec's decoder and encoder over any payloads, holes and samples
//! (ADR-0051 §8): each call answers within its bounds, and a payload's
//! duration is the one it states.

#![no_main]

use fuzz_lanes::codec_lane::case;
use fuzz_lanes::on_lane_stack;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = data.to_vec();
    on_lane_stack(move || {
        case::case(&data);
    });
});
