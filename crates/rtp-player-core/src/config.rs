//! What a stream is configured with, and what it refuses.

use std::time::Duration;

use rtp_wire::rtcp::NtpTime;
use rtp_wire::PayloadType;

use crate::clock::TICKS_PER_MS;
use crate::codec::Codec;

/// The default packet time (RFC 3551 §4.5.14).
pub const PTIME: Duration = Duration::from_millis(20);

/// The samples of one packet at the default packet time.
pub const FRAME_SAMPLES: usize = 160;

/// The default payload type number of telephone events, a dynamic one
/// (RFC 4733 §7.1).
pub const EVENT_PAYLOAD_NUMBER: u8 = 101;

/// The default report interval, RFC 3550 §6.2's minimum.
pub const REPORT_INTERVAL: Duration = Duration::from_secs(5);

/// The longest packet time a stream takes, in milliseconds.
pub const MAX_PTIME_MS: u16 = 200;

/// A stream's codec, packet time, event payload type and reports. The
/// timestamps of an SR are `ntp_base` plus the time since the origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamConfig {
    pub codec: Codec,
    pub ptime_ms: u16,
    pub event_payload_number: u8,
    pub reports: Option<ReportConfig>,
    pub ntp_base: NtpTime,
    /// Where its first numbering starts; drawn from its seed where absent.
    pub opening: Option<Opening>,
}

/// The sequence number and the timestamp of a stream's first packet, however
/// long after its start the first play comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opening {
    pub seq: u16,
    pub timestamp: u32,
}

/// RTCP reports every `interval`, naming the stream by `cname`, at most 255
/// octets (RFC 3550 §6.5.1), `limit` of them at most where one is set,
/// counting those its owner sent ([`crate::Stream::report_sent`]); the last
/// report, the one closing the stream with its BYE, aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportConfig {
    pub interval: Duration,
    pub cname: String,
    pub limit: Option<u64>,
}

/// Why a configuration is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("a packet time of {0} ms, outside 1..={MAX_PTIME_MS}")]
    Ptime(u16),
    #[error("a packet time of {ptime_ms} ms holds no whole number of the codec's {frame_samples}-sample frames")]
    FrameTime { ptime_ms: u16, frame_samples: usize },
    #[error("payload type {0}, past the 127 of its 7 bits (RFC 3550 §5.1)")]
    PayloadType(u8),
    #[error("telephone events on payload type {0}, the codec's own")]
    SharedPayloadType(u8),
    #[error("a report interval of zero")]
    Interval,
    #[error("a CNAME of {0} octets, past the 255 its length octet states (RFC 3550 §6.5)")]
    Cname(usize),
}

impl Default for StreamConfig {
    /// PCMU every 20 ms, events on payload type 101, no reports.
    fn default() -> Self {
        Self {
            codec: Codec::Pcmu,
            ptime_ms: 20,
            event_payload_number: EVENT_PAYLOAD_NUMBER,
            reports: None,
            ntp_base: NtpTime { seconds: 0, fraction: 0 },
            opening: None,
        }
    }
}

/// A configuration that passed its checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) codec: Codec,
    pub(crate) codec_type: PayloadType,
    pub(crate) event_type: PayloadType,
    pub(crate) frame_ticks: u32,
    pub(crate) reports: Option<ReportConfig>,
    pub(crate) ntp_base: NtpTime,
}

impl StreamConfig {
    pub(crate) fn checked(self) -> Result<Settings, ConfigError> {
        if self.ptime_ms == 0 || self.ptime_ms > MAX_PTIME_MS {
            return Err(ConfigError::Ptime(self.ptime_ms));
        }
        let frame_samples = self.codec.frame_samples();
        let packet_samples = usize::try_from(u32::from(self.ptime_ms).saturating_mul(TICKS_PER_MS));
        if packet_samples.map_or(true, |samples| !samples.is_multiple_of(frame_samples)) {
            return Err(ConfigError::FrameTime { ptime_ms: self.ptime_ms, frame_samples });
        }
        let codec_number = self.codec.payload_number();
        let codec_type =
            PayloadType::new(codec_number).ok_or(ConfigError::PayloadType(codec_number))?;
        let event_number = self.event_payload_number;
        let event_type =
            PayloadType::new(event_number).ok_or(ConfigError::PayloadType(event_number))?;
        if event_type == codec_type {
            return Err(ConfigError::SharedPayloadType(event_number));
        }
        if let Some(reports) = &self.reports {
            if reports.interval.is_zero() {
                return Err(ConfigError::Interval);
            }
            if reports.cname.len() > usize::from(u8::MAX) {
                return Err(ConfigError::Cname(reports.cname.len()));
            }
        }
        Ok(Settings {
            codec: self.codec,
            codec_type,
            event_type,
            frame_ticks: u32::from(self.ptime_ms).saturating_mul(TICKS_PER_MS),
            reports: self.reports,
            ntp_base: self.ntp_base,
        })
    }
}
