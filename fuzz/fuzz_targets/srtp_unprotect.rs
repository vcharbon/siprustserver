//! The packets of one SRTP session (RFC 3711, RFC 7714), one suite an input,
//! over new keys and its key stated again: each is refused as it is, no key
//! having made it, and left as it was; what the sender protects of it, the
//! receiver gives back, once.

#![no_main]

use fuzz_lanes::on_lane_stack;
use fuzz_lanes::srtp_lane::case::packets;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = data.to_vec();
    on_lane_stack(move || {
        packets(&data);
    });
});
