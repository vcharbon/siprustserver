//! A media relay's reply datagram (ADR-0051 §5: the port's reader task
//! frames every datagram the relay sends, and a command's task reads its
//! reply): the frame, the bencode decoder and every typed reply over any
//! bytes; a frame read states the cookie the datagram starts with, reads
//! with its statistics passed over, and a granted port is never 0.

#![no_main]

use fuzz_lanes::on_lane_stack;
use fuzz_lanes::rtpengine_lane::case::case;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = data.to_vec();
    on_lane_stack(move || {
        let read = case(&data);
        if let Some(body) = &read.body {
            let cookie = read.cookie.as_ref().map(String::as_bytes);
            assert!(cookie.is_ok_and(|c| data.starts_with(c)), "a frame read states its cookie");
            assert!(body.port.as_ref().map_or(true, |port| *port != 0), "a granted port is not 0");
        }
        if read.body.is_some() {
            assert!(read.passed.is_ok(), "a frame that reads reads with its statistics passed");
        }
    });
});
