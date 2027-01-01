//! The run-spec: the parts every lane reads (the driver-compiled overlay,
//! `PCAP2TEST_PIVOT_V3.md` §4.3, and what the scripted peers do to the SDP
//! they send), and the whole spec of the binary that runs with nothing
//! registered. A product's binary states its own lane blocks around the same
//! envelope.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pivot_schema::bundle::{CheckDisposition, IdentityBindings};
use pivot_schema::known_bug::KnownBug;
use pivot_schema::scoping::CheckClass;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

mod srtp;
pub use srtp::{SrtpEnd, SrtpEnds, SrtpSuite};

/// The driver-compiled overlay: the `RunConfig` fields only a §4.3 compiler (or
/// a hand-authored pilot spec) can state. Field semantics are
/// `pivot_schema::bundle::RunConfig`'s; the lane fills in the rest.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RunOverlay {
    #[serde(default)]
    pub timing_tolerance_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub injected_headers: BTreeMap<String, String>,
    /// Call id → the headers stamped on that call's dial alone
    /// (`RunConfig::call_headers`). The system's own direction of the cell
    /// (`directed`) is applied over them: a header it states for a call wins.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub call_headers: BTreeMap<String, BTreeMap<String, String>>,
    /// Explicit identity bindings; anything left unstated is allocated back
    /// from the document's `observed` values.
    #[serde(default, skip_serializing_if = "IdentityBindings::is_empty")]
    pub identities: IdentityBindings,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub claim_numbers: BTreeMap<String, Vec<String>>,
    /// Endpoint id → the socket the lane binds it at, where the document's
    /// `observed` address is not usable (it collides with the lane's own
    /// sockets, or names a port the host cannot bind).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub endpoint_addresses: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub check_scoping: BTreeMap<CheckClass, CheckDisposition>,
    /// Defects the system this spec drives is known to produce, stated per
    /// CASE. What a lane's whole deployment carries belongs on its lane block;
    /// the two are unioned.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub known_bugs: BTreeSet<KnownBug>,
}

/// How a lane's scripted peers treat the SDP they send: `verbatim` (the
/// default) rides it byte for byte, since no lane replays media; `rewrite`
/// rebooks `c=`/`m=` onto the lane's own address and ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SdpPlane {
    #[default]
    Verbatim,
    Rewrite,
}

impl SdpPlane {
    /// Whether the peers ride the SDP as stored.
    pub fn is_verbatim(&self) -> bool {
        matches!(self, SdpPlane::Verbatim)
    }
}

/// What a hosted lane's endpoints do with media: `none` (the default) sends
/// and receives none; `shape` plays each stream the document's `media`
/// gives its leg's actor, in its shape and timing, with synthetic audio,
/// and records what reaches each endpoint (`crate::media`). It needs the
/// `rewrite` plane: each leg's description names the endpoint that plays it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum MediaReplay {
    #[default]
    None,
    Shape,
}

impl MediaReplay {
    /// Whether the endpoints replay no media.
    pub fn is_none(&self) -> bool {
        matches!(self, MediaReplay::None)
    }
}

/// Which cells of a shape-mode lane keep what each listener heard, one WAV
/// per stream and one per listener in the bundle (`crate::media::keep`): `none` (the default),
/// `failing` (every cell writes them, and the campaign that knows a cell's
/// final status removes those of a cell that passes), or `all`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum KeepAudio {
    #[default]
    None,
    Failing,
    All,
}

impl KeepAudio {
    /// Whether no audio is kept.
    pub fn is_none(&self) -> bool {
        matches!(self, KeepAudio::None)
    }
}

/// Which model judges a shape-mode lane's media: `packets` (the default)
/// holds what each listener took to what was sent by SSRC, sequence number
/// and timestamp (`crate::media::figures`); `audio` holds the audio each
/// listener played out to the audio sent, frame by frame
/// (`crate::media::audio`), and so follows a system that re-originates or
/// transcodes RTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum JudgedBy {
    #[default]
    Packets,
    Audio,
}

impl JudgedBy {
    /// Whether the packet model judges.
    pub fn is_packets(&self) -> bool {
        matches!(self, JudgedBy::Packets)
    }
}

/// How a cell's media is judged: by `by`, the audio model playing each
/// listener's tape out through a buffer of `playout_depth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaJudging {
    pub by: JudgedBy,
    pub playout_depth: std::time::Duration,
}

impl Default for MediaJudging {
    /// The packet model; the receiver's own playout depth where the audio
    /// model is asked for.
    fn default() -> Self {
        Self { by: JudgedBy::Packets, playout_depth: rtp_player_core::PLAYOUT_DEPTH }
    }
}

/// The bytes of WAV files of one kind, per stream or per listener, that a
/// cell keeps at most where its lane states no bound: 8 MiB, over eight
/// minutes of one file.
pub const DEFAULT_AUDIO_MAX_BYTES: u64 = 8 * 1024 * 1024;

fn default_audio_max_bytes() -> u64 {
    DEFAULT_AUDIO_MAX_BYTES
}

fn is_default_audio_max_bytes(bytes: &u64) -> bool {
    *bytes == DEFAULT_AUDIO_MAX_BYTES
}

/// What a cell keeps of what its listeners heard: at `level`, files of
/// `max_bytes` together at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioKeeping {
    pub level: KeepAudio,
    pub max_bytes: u64,
}

/// The port book's base a lane rebooks RTP ports from under
/// [`SdpPlane::Rewrite`], where the lane states none.
pub const DEFAULT_RTP_BASE: u16 = 40_000;

fn default_rtp_base() -> u16 {
    DEFAULT_RTP_BASE
}

/// One run of the `pivot-replay` binary: a case, its lane, an output
/// directory, and the compiled run-configuration overlay (the envelope
/// `@sip/driver` emits).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RunSpec {
    /// The v3 scenario document: a file, or a case directory holding
    /// `scenario.json`. Body resources resolve beside the document.
    pub case: PathBuf,
    /// Where the run bundle is written. Owned by the run: a previous run's
    /// content under it is removed.
    pub out_dir: PathBuf,
    pub lane: LaneSpec,
    #[serde(default)]
    pub run: RunOverlay,
}

impl RunSpec {
    /// The run-spec at `path`: unreadable is an environment failure, a text
    /// that is no run-spec a refusal.
    pub fn read(path: &Path) -> Result<RunSpec, crate::Failure> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| crate::Failure::Environment(format!("read {}: {e}", path.display())))?;
        serde_json::from_str(&text).map_err(|e| {
            crate::Failure::Refused(format!("{} is not a run-spec: {e}", path.display()))
        })
    }
}

/// The lanes the binary runs with nothing registered.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum LaneSpec {
    /// The plain system (`crate::plain`) in process, on a shared simulated
    /// fabric under a paused clock anchored at the epoch. Lint is advisory.
    Simulated(SimulatedBlock),
    /// A B2BUA in its own process, on real UDP and the wall clock, every
    /// call's b-leg pinned to the cell's egress by the call's `X-Api-Call`
    /// unless the block states the system routes itself
    /// (`crate::plain_hosted`). Its cells run in the batch process
    /// (`pivot-replay batch`, `crate::plain_batch`), never on their own.
    Hosted(HostedBlock),
}

/// A hosted lane's block: where its system takes SIP, and the endpoint its
/// b-legs are dialled at. Where it publishes its metrics is the batch's
/// (`crate::plain_batch::BatchSpec`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct HostedBlock {
    /// The lane's name, echoed into the bundle.
    pub name: String,
    /// Where the system takes SIP from the caller's side, `ip:port`.
    pub ingress: String,
    /// Where the system takes SIP from the called side, `ip:port`, where that
    /// is another address than `ingress`; absent on a system of one address
    /// (`crate::lanes::sides`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub called_side: Option<String>,
    /// The `endpoints[].id` whose bound socket the system dials a b-leg at.
    pub egress_endpoint: String,
    /// Whether the system routes each call by its own configuration, to
    /// called addresses fixed before the run: no dial carries the
    /// `X-Api-Call` destination. Absent, every dial carries it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub routes_itself: bool,
    /// The port book's base, read only under [`SdpPlane::Rewrite`].
    #[serde(default = "default_rtp_base")]
    pub rtp_base: u16,
    /// What the scripted peers do to the SDP they send.
    #[serde(default, skip_serializing_if = "SdpPlane::is_verbatim")]
    pub sdp: SdpPlane,
    /// What the endpoints do with media; `shape` is refused under the
    /// `verbatim` plane.
    #[serde(default, skip_serializing_if = "MediaReplay::is_none")]
    pub media: MediaReplay,
    /// Which cells keep what each listener heard; read only under the
    /// `shape` media.
    #[serde(default, skip_serializing_if = "KeepAudio::is_none")]
    pub keep_audio: KeepAudio,
    /// The bytes one cell keeps at most of the WAV files per stream, and of
    /// those per listener.
    #[serde(
        default = "default_audio_max_bytes",
        skip_serializing_if = "is_default_audio_max_bytes"
    )]
    pub audio_max_bytes: u64,
    /// Which model judges the media; read only under the `shape` media.
    #[serde(default, skip_serializing_if = "JudgedBy::is_packets")]
    pub media_judged_by: JudgedBy,
    /// The audio model's playout depth in ms; absent, the receiver's own.
    /// Read only where the audio model judges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playout_depth_ms: Option<u64>,
    /// The ends whose media is SRTP, read only under [`SdpPlane::Rewrite`];
    /// absent, both are RTP.
    #[serde(default, skip_serializing_if = "SrtpEnds::is_rtp")]
    pub srtp: SrtpEnds,
}

impl HostedBlock {
    /// What the block's cells keep of what their listeners heard.
    pub fn audio(&self) -> AudioKeeping {
        AudioKeeping { level: self.keep_audio, max_bytes: self.audio_max_bytes }
    }

    /// How the block's cells' media is judged.
    pub fn judging(&self) -> MediaJudging {
        judging_of(self.media_judged_by, self.playout_depth_ms)
    }
}

/// The simulated lane's knobs.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct SimulatedBlock {
    /// The lane's id, where a pack declares it: the replay binary runs the
    /// system it registers under that name ([`crate::cli`]). Absent, the
    /// built-in lane, whose system is the plain one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Where the system takes SIP from the caller's side on the simulated
    /// fabric, `ip:port`, where the lane states it; absent, where the system
    /// stands (`crate::register::Stood::ingress`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress: Option<String>,
    /// Where the system takes SIP from the called side on the simulated
    /// fabric, where that is another address than `ingress`
    /// (`crate::lanes::sides`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub called_side: Option<String>,
    /// The `endpoints[].id` whose bound socket the system dials a b-leg at.
    pub egress_endpoint: String,
    /// The port book's base, read only under [`SdpPlane::Rewrite`].
    #[serde(default = "default_rtp_base")]
    pub rtp_base: u16,
    /// What the scripted peers do to the SDP they send.
    #[serde(default, skip_serializing_if = "SdpPlane::is_verbatim")]
    pub sdp: SdpPlane,
    /// What the endpoints do with media; `shape` plays it on the fabric
    /// through the system's media plane, refused under the `verbatim` plane
    /// and where the system binds none.
    #[serde(default, skip_serializing_if = "MediaReplay::is_none")]
    pub media: MediaReplay,
    /// Which cells keep what each listener heard; read only under the
    /// `shape` media.
    #[serde(default, skip_serializing_if = "KeepAudio::is_none")]
    pub keep_audio: KeepAudio,
    /// The bytes one cell keeps at most of the WAV files per stream, and of
    /// those per listener.
    #[serde(
        default = "default_audio_max_bytes",
        skip_serializing_if = "is_default_audio_max_bytes"
    )]
    pub audio_max_bytes: u64,
    /// Which model judges the media; read only under the `shape` media.
    #[serde(default, skip_serializing_if = "JudgedBy::is_packets")]
    pub media_judged_by: JudgedBy,
    /// The audio model's playout depth in ms; absent, the receiver's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playout_depth_ms: Option<u64>,
    /// The ends whose media is SRTP, read only under [`SdpPlane::Rewrite`];
    /// absent, both are RTP.
    #[serde(default, skip_serializing_if = "SrtpEnds::is_rtp")]
    pub srtp: SrtpEnds,
}

impl SimulatedBlock {
    /// What the block's cells keep of what their listeners heard.
    pub fn audio(&self) -> AudioKeeping {
        AudioKeeping { level: self.keep_audio, max_bytes: self.audio_max_bytes }
    }

    /// How the block's cells' media is judged.
    pub fn judging(&self) -> MediaJudging {
        judging_of(self.media_judged_by, self.playout_depth_ms)
    }
}

/// The judging of the model `by`, its playout depth `depth_ms` where stated,
/// else the receiver's own.
fn judging_of(by: JudgedBy, depth_ms: Option<u64>) -> MediaJudging {
    let default = MediaJudging::default();
    MediaJudging {
        by,
        playout_depth: depth_ms.map_or(default.playout_depth, std::time::Duration::from_millis),
    }
}

#[cfg(test)]
#[path = "spec_tests.rs"]
mod tests;
