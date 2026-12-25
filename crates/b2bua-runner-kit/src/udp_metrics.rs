//! The node's [`UdpTransportMetrics`] over the sockets of its homes over UDP, in
//! the series a node of one home exports, with no label added: the queue
//! bound is the configured bound of one socket, as the brake reads it; the
//! queue depth is the deepest home's and the oldest datagram's wait the
//! longest, so one home's backlog shows; each counter is summed over the
//! homes. Over one socket each reads that socket's own figure.

use std::sync::Arc;

use b2bua::ingress_brake::IngressBrakeCounters;
use b2bua::metrics::{LiveGauge, UdpTransportMetrics};
use sip_net::{UdpEndpoint, UdpEndpointCounters};

/// The metrics of the sockets `endpoints`, each bound with an inbound queue of
/// `queue_max` and a brake recording into `brake`.
pub(crate) fn over_homes(
    queue_max: usize,
    brake: IngressBrakeCounters,
    endpoints: Vec<Arc<dyn UdpEndpoint>>,
) -> UdpTransportMetrics {
    let endpoints: Arc<[Arc<dyn UdpEndpoint>]> = endpoints.into();
    let depth: LiveGauge = {
        let endpoints = endpoints.clone();
        Arc::new(move || endpoints.iter().map(|ep| ep.queue_depth() as u64).max().unwrap_or(0))
    };
    let wait: LiveGauge = {
        let endpoints = endpoints.clone();
        Arc::new(move || endpoints.iter().map(|ep| wait_ms(ep.as_ref())).max().unwrap_or(0))
    };
    let counters = Arc::new(move || {
        endpoints.iter().fold(UdpEndpointCounters::default(), |sum, ep| add(sum, ep.counters()))
    });
    UdpTransportMetrics::new(queue_max, brake, depth, counters).with_queue_wait(wait)
}

/// How long `endpoint`'s oldest queued datagram has waited, ms.
fn wait_ms(endpoint: &dyn UdpEndpoint) -> u64 {
    u64::try_from(endpoint.queue_wait().as_millis()).unwrap_or(u64::MAX)
}

/// `a` and `b` added field by field.
fn add(a: UdpEndpointCounters, b: UdpEndpointCounters) -> UdpEndpointCounters {
    UdpEndpointCounters {
        enqueued: a.enqueued.saturating_add(b.enqueued),
        tail_dropped: a.tail_dropped.saturating_add(b.tail_dropped),
        pre_ingress_dropped: a.pre_ingress_dropped.saturating_add(b.pre_ingress_dropped),
        pre_ingress_replies: a.pre_ingress_replies.saturating_add(b.pre_ingress_replies),
        pre_ingress_reply_failures: a
            .pre_ingress_reply_failures
            .saturating_add(b.pre_ingress_reply_failures),
        pre_ingress_panics: a.pre_ingress_panics.saturating_add(b.pre_ingress_panics),
        send_would_block: a.send_would_block.saturating_add(b.send_would_block),
        recv_errors: a.recv_errors.saturating_add(b.recv_errors),
        kernel_rx_dropped: a.kernel_rx_dropped.saturating_add(b.kernel_rx_dropped),
    }
}

#[cfg(test)]
mod tests;
