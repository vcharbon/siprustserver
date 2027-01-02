//! The integration tests of `rtp-wire`: packets built by hand from the
//! layouts of RFC 3550 §5 and §6 and RFC 4733 §2.3, every refusal of a
//! reader, write-then-read over arbitrary fields, arbitrary bytes through
//! every reader, the serial types against wide integers, the extended
//! sequence tracker against the sender's own numbering, its reception
//! figures (RFC 3550 appendix A.3), the interarrival jitter (appendix A.8),
//! and the no-panic property lane
//! (ADR-0051 §8).

mod arbitrary_bytes;
mod demux;
mod event;
mod jitter;
mod no_panic_lane;
mod payload_types;
mod reception;
mod rtcp_forms;
mod rtcp_read;
mod rtcp_roundtrip;
mod rtp_read;
mod rtp_roundtrip;
mod seq_tracker;
mod serial;
mod strategies;
mod writers;
