//! The SDES key parameters of a peer's `crypto` attribute (RFC 4568), read
//! for each suite: a key that reads is written as text that reads back.

#![no_main]

use fuzz_lanes::on_lane_stack;
use fuzz_lanes::srtp_lane::case::key_params;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = data.to_vec();
    on_lane_stack(move || {
        key_params(&data);
    });
});
