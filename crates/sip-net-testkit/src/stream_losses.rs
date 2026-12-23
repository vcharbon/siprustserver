//! What connections lost of the messages they were given, which a layer close
//! reports.

use std::net::SocketAddr;

use sip_net::stream::{CloseReason, StreamCounters};

/// Each endpoint of `binds` whose connections lost messages, and how. A peer
/// that closed one and an endpoint dropped lose none by themselves.
pub(crate) fn found(binds: Vec<(SocketAddr, StreamCounters)>) -> Vec<(SocketAddr, String)> {
    let lossy = binds.into_iter().map(|(at, counters)| (at, losses(&counters)));
    let lossy = lossy.filter(|(_, lost)| !lost.is_empty());
    lossy
        .map(|(at, l)| (at, format!("connections of {at} lost messages: {}", l.join(", "))))
        .collect()
}

fn losses(counters: &StreamCounters) -> Vec<String> {
    let harmless = [CloseReason::PeerClosed, CloseReason::Released];
    let closed = CloseReason::ALL.into_iter().filter(|reason| !harmless.contains(reason));
    let closed = closed.map(|reason| (reason.label(), counters.closed(reason)));
    let lost = closed.chain([("unsent", counters.unsent)]);
    lost.filter(|(_, count)| *count > 0).map(|(why, count)| format!("{why} {count}")).collect()
}
