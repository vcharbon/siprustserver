//! A media relay's callback body (the rtpengine port's listener reads every
//! body a request to it carries): the reader of the body's fixed frame over
//! any bytes; a session read is at most the longest name, and framed again
//! it is the body.

#![no_main]

use fuzz_lanes::on_lane_stack;
use fuzz_lanes::rtpengine_lane::callback::framed_again;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = data.to_vec();
    on_lane_stack(move || {
        assert!(framed_again(&data), "a session read is at most MAX_NAME, framed as the body");
    });
});
