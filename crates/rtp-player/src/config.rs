//! What a player is configured with, where it sends, and what it refuses.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use rtp_player_core::{ConfigError, ListenConfig, ReportConfig, StreamConfig};
use sip_net::BindError;
use tokio::time::Instant;

/// A player's stream and listener configurations, the seed its stream
/// draws its numberings from, and the instant its clock counts from, its
/// start where none is stated: players sharing one hand a numbering from
/// one to another, and their tapes stand on one clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayerConfig {
    pub stream: StreamConfig,
    pub listen: ListenConfig,
    pub seed: u64,
    pub origin: Option<Instant>,
}

impl PlayerConfig {
    /// PCMU every 20 ms, no RTCP, the default listener bounds, `seed`.
    pub fn seeded(seed: u64) -> Self {
        let (stream, listen) = (StreamConfig::default(), ListenConfig::default());
        Self { stream, listen, seed, origin: None }
    }

    /// [`seeded`](Self::seeded) with a seed made of `addr`, the address the
    /// player binds: players on distinct addresses draw distinct numberings,
    /// and a run repeats its own.
    pub fn for_address(addr: SocketAddr) -> Self {
        Self::seeded(seed_of(addr))
    }

    /// This configuration with RTCP reports every `interval`, naming the
    /// player by `cname`.
    #[must_use]
    pub fn with_reports(mut self, interval: Duration, cname: impl Into<String>) -> Self {
        self.stream.reports = Some(ReportConfig { interval, cname: cname.into(), limit: None });
        self
    }

    /// This configuration sending `limit` reports at most at their
    /// interval, the one closing the stream with its BYE aside; no effect
    /// without reports.
    #[must_use]
    pub fn with_report_limit(mut self, limit: u64) -> Self {
        if let Some(reports) = &mut self.stream.reports {
            reports.limit = Some(limit);
        }
        self
    }
}

/// The seed of `addr`: its IP's octets and its port, packed.
fn seed_of(addr: SocketAddr) -> u64 {
    let ip = match addr.ip() {
        IpAddr::V4(v4) => u64::from(u32::from(v4)),
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let high = u64::try_from(bits >> 64).unwrap_or_default();
            let low = u64::try_from(bits & u128::from(u64::MAX)).unwrap_or_default();
            high ^ low
        }
    };
    (ip << 16) ^ u64::from(addr.port())
}

/// The far party's addresses: RTP, and RTCP on the port above it when there
/// is one (RFC 3550 §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Far {
    pub rtp: SocketAddr,
    pub rtcp: Option<SocketAddr>,
}

impl Far {
    /// The far party at RTP address `rtp`, its RTCP on the port above.
    pub fn of(rtp: SocketAddr) -> Self {
        let rtcp = rtp.port().checked_add(1).map(|port| SocketAddr::new(rtp.ip(), port));
        Self { rtp, rtcp }
    }
}

/// Why a player is not made.
#[derive(Debug, thiserror::Error)]
pub enum PlayerError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("RTCP reports configured on a player with no RTCP endpoint")]
    NoRtcpEndpoint,
    #[error("the RTP port {0} has no port above it for RTCP")]
    NoPortAbove(u16),
    #[error(transparent)]
    Bind(#[from] BindError),
}
