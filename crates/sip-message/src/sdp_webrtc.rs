//! The description of a WebRTC endpoint's audio stream: ICE (RFC 8839),
//! DTLS-SRTP (RFC 5763, RFC 8842) and RTCP multiplexed (RFC 5761) on one
//! transport, in the profile `UDP/TLS/RTP/SAVPF` (RFC 8834 §4.2). Read and
//! judged as an offer ([`read_offer`]) or as an answer ([`read_answer`]), and
//! written as either ([`write_offer`], [`write_answer`]) for a media relay that
//! speaks for the other party.
//!
//! What is served:
//!
//! - one `m=` line, of audio: a description of several is refused;
//! - the profile `UDP/TLS/RTP/SAVPF` alone, of those RFC 8829 §5.1.2 names;
//! - RTCP multiplexed: a description that does not state it is refused;
//! - one certificate, its fingerprint by SHA-256, SHA-384 or SHA-512: one by
//!   any other hash function is passed over (RFC 8122 §5).
//!
//! The `c=` line is not read: an endpoint that trickles states the unspecified
//! address (RFC 8839 §4.3.1), and no hold. The ICE password shows in no `Debug`
//! and in no refusal.

use std::fmt;
use std::net::SocketAddr;

use crate::sdp_doc::SdpDirection;

mod read;
mod write;

pub use read::{read_answer, read_offer, read_stream};
pub use write::{write_answer, write_offer, Described, Transport};

/// A WebRTC stream's user fragment and password, each of its length and
/// characters (RFC 8839 §5.4).
#[derive(Clone, PartialEq, Eq)]
pub struct IceCredentials {
    ufrag: String,
    pwd: String,
}

impl IceCredentials {
    /// `None` where one of the two is off its grammar.
    pub fn new(ufrag: &str, pwd: &str) -> Option<Self> {
        let is_ice = |text: &str, shortest: usize| {
            let is_char = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
            (shortest..=256).contains(&text.len()) && text.bytes().all(is_char)
        };
        (is_ice(ufrag, 4) && is_ice(pwd, 22))
            .then(|| Self { ufrag: ufrag.to_owned(), pwd: pwd.to_owned() })
    }

    pub fn ufrag(&self) -> &str {
        &self.ufrag
    }

    pub fn pwd(&self) -> &str {
        &self.pwd
    }
}

impl fmt::Debug for IceCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IceCredentials").field("ufrag", &self.ufrag).finish_non_exhaustive()
    }
}

/// A host candidate of RTP over UDP at an IP literal (RFC 8839 §5.1), the one
/// kind read and written. `Display` writes the attribute, without `a=`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub foundation: String,
    pub priority: u32,
    pub at: SocketAddr,
}

impl fmt::Display for Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { foundation, priority, at } = self;
        write!(f, "candidate:{foundation} 1 UDP {priority} {} {} typ host", at.ip(), at.port())
    }
}

/// A hash function a fingerprint is served by, the preferred first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    const ALL: [Hash; 3] = [Hash::Sha256, Hash::Sha384, Hash::Sha512];

    /// Its name (RFC 8122 §5).
    pub fn name(self) -> &'static str {
        match self {
            Hash::Sha256 => "sha-256",
            Hash::Sha384 => "sha-384",
            Hash::Sha512 => "sha-512",
        }
    }

    /// The octets of its value.
    fn octets(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }
}

/// A certificate's fingerprint. `Display` writes the value of the attribute,
/// the hash in upper case (RFC 8122 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    hash: Hash,
    octets: String,
}

impl Fingerprint {
    pub fn hash(&self) -> Hash {
        self.hash
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.hash.name(), self.octets)
    }
}

/// A `setup` attribute (RFC 4145 §4), but for `holdconn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setup {
    ActPass,
    Active,
    Passive,
}

impl Setup {
    pub fn token(self) -> &'static str {
        match self {
            Setup::ActPass => "actpass",
            Setup::Active => "active",
            Setup::Passive => "passive",
        }
    }
}

/// The side of a DTLS handshake an endpoint takes (RFC 5763 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DtlsRole {
    /// `setup:active`.
    Client,
    /// `setup:passive`.
    Server,
}

impl DtlsRole {
    /// The role of the peer of an endpoint of this one.
    pub fn other(self) -> Self {
        match self {
            DtlsRole::Client => DtlsRole::Server,
            DtlsRole::Server => DtlsRole::Client,
        }
    }

    pub fn setup(self) -> Setup {
        match self {
            DtlsRole::Client => Setup::Active,
            DtlsRole::Server => Setup::Passive,
        }
    }
}

/// A payload format under its number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Format {
    pub number: u8,
    /// Its `a=rtpmap` as written, or the mapping of numbers 0 and 8
    /// (RFC 3551 §6); `None` where neither binds the number.
    pub encoding: Option<String>,
    /// Its `a=fmtp` parameters.
    pub parameters: Option<String>,
}

impl Format {
    /// `telephone-event/8000` under `number` (RFC 4733), its events those it
    /// has where none are stated.
    pub fn events(number: u8) -> Self {
        Self { number, encoding: Some(EVENTS.to_owned()), parameters: None }
    }

    /// Whether it is of the audio encoding `name/rate`.
    fn is_of(&self, encoding: &str) -> bool {
        let canonical = |text: &str| crate::sdp_doc::canonical_rtpmap("audio", text);
        self.encoding
            .as_ref()
            .is_some_and(|own| canonical(own).eq_ignore_ascii_case(&canonical(encoding)))
    }
}

const EVENTS: &str = "telephone-event/8000";

/// A law of G.711, both of which every WebRTC endpoint has (RFC 7874 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Law {
    Pcmu,
    Pcma,
}

impl Law {
    /// The law under its static number (RFC 3551 §6).
    pub fn format(self) -> Format {
        let (number, encoding) = match self {
            Law::Pcmu => (0, "PCMU/8000"),
            Law::Pcma => (8, "PCMA/8000"),
        };
        Format { number, encoding: Some(encoding.to_owned()), parameters: None }
    }
}

/// What a description states of its audio stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebrtcStream {
    pub ice: IceCredentials,
    /// Whether its author is a lite agent (RFC 8839 §5.3).
    pub lite: bool,
    /// Its `ice-options`, the session's then the stream's (RFC 8839 §5.6).
    pub options: Vec<String>,
    /// Its host candidates of RTP over UDP at an IP literal, others passed
    /// over.
    pub candidates: Vec<Candidate>,
    /// The fingerprint of its certificate, by the preferred [`enum@Hash`].
    pub fingerprint: Fingerprint,
    pub setup: Setup,
    pub tls_id: Option<String>,
    pub mid: Option<String>,
    /// Whether a BUNDLE group holds its `mid` (RFC 9143 §7).
    pub bundled: bool,
    /// Its formats in its author's order.
    pub formats: Vec<Format>,
    pub direction: SdpDirection,
}

impl WebrtcStream {
    /// The role its author has of a peer that takes the server's where it may
    /// choose.
    pub fn role(&self) -> DtlsRole {
        match self.setup {
            Setup::ActPass | Setup::Active => DtlsRole::Client,
            Setup::Passive => DtlsRole::Server,
        }
    }

    /// The laws of G.711 it has, in its author's order.
    pub fn laws(&self) -> Vec<Law> {
        let law = |format: &Format| {
            [Law::Pcmu, Law::Pcma]
                .into_iter()
                .find(|law| law.format().encoding.is_some_and(|encoding| format.is_of(&encoding)))
        };
        self.formats.iter().filter_map(law).collect()
    }

    /// `law` and `telephone-event/8000` where it has one, each as its author
    /// wrote it, under its author's number; `None` where it lacks `law`.
    pub fn g711(&self, law: Law) -> Option<Vec<Format>> {
        let of = |encoding: &str| self.formats.iter().find(|format| format.is_of(encoding));
        let speech = of(law.format().encoding.as_deref()?)?;
        Some(std::iter::once(speech).chain(of(EVENTS)).cloned().collect())
    }
}

/// Why a description is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It is no session description, or has no audio stream at a port.
    NoStream,
    /// It has more than one `m=` line.
    SeveralStreams,
    /// It is an answer that rejects the stream: port 0 (RFC 3264 §6).
    Rejected,
    /// The profile is not `UDP/TLS/RTP/SAVPF`.
    Profile,
    /// `ice-ufrag` or `ice-pwd` is missing or off its grammar.
    Ice,
    /// No fingerprint by a hash function served is stated, or one is off its
    /// grammar.
    Fingerprint,
    /// Fingerprints of several certificates are stated.
    SeveralCertificates,
    /// `setup` is missing, `holdconn`, or `actpass` in an answer.
    Setup,
    /// `tls-id` is off its grammar (RFC 8842 §4).
    TlsId,
    /// `rtcp-mux` is not stated.
    RtcpMux,
    /// The `mid` is no token, or is not the one offered.
    Mid,
    /// The formats are no payload types, or an answer's none that was offered.
    Formats,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refused::NoStream => "no audio stream",
            Refused::SeveralStreams => "more than one m= line",
            Refused::Rejected => "the stream is rejected",
            Refused::Profile => "a profile other than UDP/TLS/RTP/SAVPF",
            Refused::Ice => "no ICE credentials",
            Refused::Fingerprint => "no fingerprint by SHA-256, SHA-384 or SHA-512",
            Refused::SeveralCertificates => "fingerprints of several certificates",
            Refused::Setup => "no DTLS role",
            Refused::TlsId => "a malformed tls-id",
            Refused::RtcpMux => "RTCP not multiplexed",
            Refused::Mid => "another mid than the one offered",
            Refused::Formats => "no payload format offered",
        })
    }
}

impl std::error::Error for Refused {}

#[cfg(test)]
mod tests;
