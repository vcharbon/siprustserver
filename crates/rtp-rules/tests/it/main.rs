//! The integration tests of `rtp-rules`: each rule against a trace that
//! trips it and its legitimate neighbour, the player making the compliant
//! side; the two uses' levels; arbitrary records and arbitrary scripts.

mod arbitrary;
mod element_pairs;
mod exchanges;
mod levels;
mod marker;
mod pass_through;
mod records;
mod rtcp;
mod sequence;
mod signalling;
mod ssrc;
mod telephone_event;
mod through_signalled;
mod timestamp;
