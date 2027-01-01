//! What a session with a side secured by SDES (RFC 4568) adds to the
//! protocol: the profile of a side's stream, a `crypto` line, the
//! descriptions written of such a session, and the one a reply states. Key
//! parameters are wiped on drop, and printed nowhere.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use zeroize::Zeroizing;

use crate::bencode::Dict;
use crate::description::{
    connection, listing_dynamic, rtcp_line, Direction, Stream, PAYLOAD_TYPES, PLACEHOLDER_PORT,
};
use crate::reply::ReplyError;

/// The profile of a side's stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// RTP in the clear.
    Avp,
    /// SRTP (RFC 3711 §12).
    Savp,
}

impl Profile {
    /// The profile as an `m=` line and the key `transport protocol` name it.
    pub fn name(self) -> &'static str {
        match self {
            Profile::Avp => "RTP/AVP",
            Profile::Savp => "RTP/SAVP",
        }
    }
}

/// A `crypto` line: its tag, its suite, and its key parameters, which its
/// `Debug` does not print.
#[derive(Clone, PartialEq, Eq)]
pub struct CryptoLine {
    pub tag: u32,
    pub suite: String,
    /// What follows the suite: the key method, the key, and what is stated
    /// beside them.
    pub params: Zeroizing<String>,
}

impl CryptoLine {
    /// The line `value` is the value of: `<tag> <suite> <params>`.
    fn read(value: &str) -> Option<Self> {
        let (tag, rest) = value.split_once(' ')?;
        let (suite, params) = rest.split_once(' ')?;
        let is_tag = (1..=9).contains(&tag.len()) && tag.bytes().all(|byte| byte.is_ascii_digit());
        let tag = is_tag.then(|| tag.parse().ok()).flatten()?;
        Some(Self { tag, suite: suite.to_owned(), params: Zeroizing::new(params.to_owned()) })
    }
}

impl fmt::Debug for CryptoLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut line = f.debug_struct("CryptoLine");
        line.field("tag", &self.tag).field("suite", &self.suite).finish_non_exhaustive()
    }
}

/// The room of a description before it is written: it is never moved as it
/// grows, which would leave a copy of its key behind.
const ROOM: usize = 1_024;

/// The description of `stream` in `profile`, keyed by `crypto` when it is
/// given. A secured stream with no line states its party's address and
/// leaves the key the relay holds of it.
pub fn of_party(
    stream: &Stream,
    profile: Profile,
    crypto: Option<&CryptoLine>,
) -> Zeroizing<String> {
    let at = stream.rtp;
    let mut sdp = head(at, profile, PAYLOAD_TYPES);
    sdp.push_str(&rtcp_line(stream));
    if let Some(CryptoLine { tag, suite, params }) = crypto {
        sdp.push_str(&format!("a=crypto:{tag} {suite} "));
        sdp.push_str(params);
        sdp.push_str("\r\n");
    }
    flowing(sdp, stream.direction)
}

/// The description of a side with no party yet, in `profile`: the
/// unspecified address, port [`PLACEHOLDER_PORT`], every dynamic payload
/// number listed.
pub fn of_nobody(profile: Profile, direction: Direction) -> Zeroizing<String> {
    let nowhere = SocketAddr::new(IpAddr::from([0, 0, 0, 0]), PLACEHOLDER_PORT);
    flowing(head(nowhere, profile, &listing_dynamic()), direction)
}

fn head(at: SocketAddr, profile: Profile, types: &str) -> Zeroizing<String> {
    let mut sdp = Zeroizing::new(String::with_capacity(ROOM));
    let (connection, port, profile) = (connection(at.ip()), at.port(), profile.name());
    sdp.push_str(&format!("v=0\r\no=- 1 1 {connection}\r\ns=-\r\nc={connection}\r\nt=0 0\r\n"));
    sdp.push_str(&format!("m=audio {port} {profile} {types}\r\n"));
    sdp
}

fn flowing(mut sdp: Zeroizing<String>, direction: Direction) -> Zeroizing<String> {
    sdp.push_str(&format!("a={}\r\n", direction.attribute()));
    sdp
}

/// What the description of a reply states of its one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Described {
    /// The port the relay receives the stream at.
    pub port: u16,
    /// Its profile; `None` for any other than the two of [`Profile`].
    pub profile: Option<Profile>,
    /// Its `crypto` lines, in order.
    pub crypto: Vec<CryptoLine>,
    /// Whether it states a key any other way: a `crypto` line that does not
    /// read, a `k=` line, or an attribute of DTLS-SRTP (RFC 5763).
    pub keyed_otherwise: bool,
}

/// What the description of `body`'s `sdp` states, which has one stream, of
/// audio, on a port other than 0.
pub fn described(body: &Dict<'_>) -> Result<Described, ReplyError> {
    let sdp = body.get("sdp").ok_or(ReplyError::Missing("sdp"))?;
    let sdp = sdp.as_text().ok_or(ReplyError::Malformed("sdp"))?;
    let (crypto, others): (Vec<&str>, Vec<&str>) =
        sdp.lines().partition(|line| line.starts_with("a=crypto:"));
    let doc = sip_message::parse_sdp_body(others.join("\r\n").as_bytes());
    let doc = doc.ok_or(ReplyError::NoStream)?;
    let [media] = doc.media.as_slice() else { return Err(ReplyError::NoStream) };
    let port = media.port.filter(|port| *port != 0).and_then(|port| u16::try_from(port).ok());
    let port = port.filter(|_| media.r#type.eq_ignore_ascii_case("audio"));
    let values = crypto.iter().filter_map(|line| line.strip_prefix("a=crypto:"));
    let lines: Vec<Option<CryptoLine>> = values.map(CryptoLine::read).collect();
    const KEYING: [&str; 4] = ["k=", "a=fingerprint", "a=setup", "a=tls-id"];
    let keys = |line: &&str| KEYING.iter().any(|keying| line.starts_with(keying));
    Ok(Described {
        port: port.ok_or(ReplyError::NoStream)?,
        profile: [Profile::Avp, Profile::Savp]
            .into_iter()
            .find(|profile| profile.name() == media.transport),
        keyed_otherwise: others.iter().any(keys) || lines.iter().any(Option::is_none),
        crypto: lines.into_iter().flatten().collect(),
    })
}
