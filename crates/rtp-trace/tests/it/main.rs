//! The integration tests of `rtp-trace`: the payload hash against the
//! published FNV-1a vectors, what a record keeps of RTP, RTCP and other
//! datagrams built by `rtp-wire`'s writers, the trace's queries by flow and
//! around an instant, and the stream views with their events.

mod hash;
mod packets;
mod seen;
mod stream;
mod trace;
