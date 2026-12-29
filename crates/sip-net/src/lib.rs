//! sip-net — the SIP signaling network layer.
//!
//! The DI seam is the [`SignalingNetwork`] trait ([`net`]); its production
//! implementation is [`RealSignalingNetwork`], `tokio::net::UdpSocket`-backed
//! ([`real`]). [`CaptureEndpoint`] ([`capture`]) appends what an endpoint sends
//! and delivers to a pcapng file. SIP over connections is the same seam ([`stream`]). The simulated fabric, the recording and audit decorators and the
//! wire-trace projection implement the same seam in `sip-net-testkit`. A
//! datagram's parse made on the receive path ([`Arrival`]) travels with it
//! through the queue, so it is parsed once.

// The panic set at deny outside test code (ADR-0051 §3).
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

pub mod arrival;
pub mod capture;
pub mod fragmentation;
pub mod limit;
pub mod link;
pub mod listeners;
pub mod net;
pub mod parse_guard;
mod pcapng;
pub mod poison;
pub mod pre_ingress;
pub mod queue;
pub mod real;
pub mod socket_stats;
pub mod stream;
pub mod traffic;
pub mod types;

pub use arrival::{framing_of, Arrival};
pub use capture::CaptureEndpoint;
pub use limit::{MessageLimit, PeerRates, Sender};
pub use net::{SignalingNetwork, UdpEndpoint};
pub use parse_guard::{parse_datagram, ParseOutcome, ParserPanicked};
pub use real::RealSignalingNetwork;
pub use sip_message::datagram::{max_udp_payload, MAX_UDP6_PAYLOAD, MAX_UDP_PAYLOAD};
pub use sip_message::ip_literal::{ip_host, ip_socket_addr};
pub use stream::{BindStreamOpts, StreamCounters, StreamLimits};
pub use traffic::Traffic;
pub use types::{
    all_ua_roles, BindError, BindErrorReason, BindSummary, BindUdpOpts, Closed, ConnectionId,
    Handed, OpenAt, Origin, PeerAt, PeerTap, PreIngressAction, PreIngressHook, QueueLoad,
    ReEmitKind, Recipient, RecvDisposition, RecvTap, SendError, SendErrorKind, SendNote, SendTap,
    Sign, SocketBuffers, UaRole, UdpEndpointCounters, UdpPacket, UndeliveredPacket, UnreachedTap,
    Unsent,
};
