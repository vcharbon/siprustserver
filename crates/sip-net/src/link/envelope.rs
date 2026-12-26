//! What travels on the link of a front proxy and a worker: each SIP message whole
//! and untouched, behind the facts of the connection it came on or is for. Nothing
//! a peer writes is read as one of them.
//!
//! An envelope is a [`Head`] of [`HEAD_BYTES`], the facts, the message.

use std::net::SocketAddr;
use std::sync::Arc;

use sip_message::{Bytes, Transport};

use super::fields::{Reader, Writer};
use crate::stream::{Ends, PeerCertificate, PeerIdentity, PeerName, TlsVersion};
use crate::types::PeerAt;

/// The first bytes of every envelope, its version last.
const MARK: [u8; 3] = [0x53, 0x4c, 1];

/// The bytes of a head: the mark, the kind, the length of the facts, that of the
/// message.
pub const HEAD_BYTES: usize = 12;

/// The most bytes of facts. The longest are those of a certificate, which TLS itself
/// bounds at 64 KB.
const FACTS_MAX: usize = 96 * 1_024;

/// Why bytes are no envelope, or facts make none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BadEnvelope {
    #[error("not the start of an envelope of this version")]
    Mark,
    #[error("an envelope of no known kind")]
    Kind,
    #[error("facts or a message longer than an envelope holds")]
    TooLong,
    #[error("the facts do not read")]
    Facts,
}

/// One address peers reach the front proxy at over connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Outside {
    pub transport: Transport,
    pub address: SocketAddr,
}

/// What the front proxy says first on a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Greeting {
    /// The addresses it holds now.
    pub holds: Vec<Outside>,
}

/// What the worker answers a [`Greeting`] with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    pub incarnation: String,
    /// Whether it takes calls and holds those it had.
    pub is_ready: bool,
}

/// Where a message for the worker came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameOn {
    pub outside: Outside,
    /// The peer that sent it: over TLS always, over TCP never.
    pub peer: Option<Arc<PeerIdentity>>,
}

impl CameOn {
    fn is_sound(&self) -> bool {
        self.peer.is_some() == (self.outside.transport == Transport::Tls)
    }
}

/// Whom a message for the proxy is for; where it goes is what the message says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoesTo {
    pub outside: Outside,
    /// The authenticated peer it is for, and nobody else.
    pub peer: Option<PeerAt>,
}

/// The facts of an envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Facts {
    Greeting(Greeting),
    Welcome(Welcome),
    CameOn(CameOn),
    GoesTo(GoesTo),
}

/// The lengths and the kind of an envelope, read before anything of it is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    kind: u8,
    pub facts: usize,
    pub message: usize,
}

impl Head {
    /// Reads `bytes`; a message longer than `max_message` is refused.
    pub fn read(bytes: &[u8; HEAD_BYTES], max_message: usize) -> Result<Self, BadEnvelope> {
        let [m0, m1, m2, kind, f0, f1, f2, f3, b0, b1, b2, b3] = *bytes;
        if [m0, m1, m2] != MARK {
            return Err(BadEnvelope::Mark);
        }
        if !(1..=4).contains(&kind) {
            return Err(BadEnvelope::Kind);
        }
        let len = |bytes| usize::try_from(u32::from_be_bytes(bytes)).unwrap_or(usize::MAX);
        let (facts, message) = (len([f0, f1, f2, f3]), len([b0, b1, b2, b3]));
        let carries = kind == 3 || kind == 4;
        if facts > FACTS_MAX || message > if carries { max_message } else { 0 } {
            return Err(BadEnvelope::TooLong);
        }
        Ok(Self { kind, facts, message })
    }

    /// The facts of the envelope this heads, `bytes` being all of them.
    pub fn facts_in(self, bytes: &[u8]) -> Result<Facts, BadEnvelope> {
        let mut reader = Reader::new(bytes);
        let facts = match self.kind {
            1 => Facts::Greeting(greeting(&mut reader)?),
            2 => Facts::Welcome(Welcome {
                incarnation: reader.text()?.to_string(),
                is_ready: reader.flag()?,
            }),
            3 => Facts::CameOn(came_on(&mut reader)?),
            4 => Facts::GoesTo(goes_to(&mut reader)?),
            _ => return Err(BadEnvelope::Kind),
        };
        reader.end()?;
        Ok(facts)
    }
}

impl Facts {
    fn kind(&self) -> u8 {
        match self {
            Self::Greeting(_) => 1,
            Self::Welcome(_) => 2,
            Self::CameOn(_) => 3,
            Self::GoesTo(_) => 4,
        }
    }

    /// The envelope of these facts around `message`.
    pub fn around(&self, message: &[u8]) -> Result<Bytes, BadEnvelope> {
        let mut facts = Writer::default();
        match self {
            Self::Greeting(greeting) => {
                facts.count(greeting.holds.len())?;
                for outside in &greeting.holds {
                    write_outside(&mut facts, *outside);
                }
            }
            Self::Welcome(welcome) => {
                facts.bytes(welcome.incarnation.as_bytes())?;
                facts.flag(welcome.is_ready);
            }
            Self::CameOn(came) => {
                if !came.is_sound() {
                    return Err(BadEnvelope::Facts);
                }
                write_outside(&mut facts, came.outside);
                facts.flag(came.peer.is_some());
                if let Some(peer) = &came.peer {
                    write_identity(&mut facts, peer)?;
                }
            }
            Self::GoesTo(to) => {
                write_outside(&mut facts, to.outside);
                facts.flag(to.peer.is_some());
                if let Some(peer) = &to.peer {
                    facts.bytes(peer.name.as_str().as_bytes())?;
                    facts.flag(peer.last_at.is_some());
                    if let Some(at) = peer.last_at {
                        facts.address(at);
                    }
                }
            }
        }
        let Writer(facts) = facts;
        if facts.len() > FACTS_MAX {
            return Err(BadEnvelope::TooLong);
        }
        let len = |bytes: &[u8]| u32::try_from(bytes.len()).map_err(|_| BadEnvelope::TooLong);
        let mut whole = Vec::with_capacity(HEAD_BYTES + facts.len() + message.len());
        whole.extend_from_slice(&MARK);
        whole.push(self.kind());
        whole.extend_from_slice(&len(&facts)?.to_be_bytes());
        whole.extend_from_slice(&len(message)?.to_be_bytes());
        whole.extend_from_slice(&facts);
        whole.extend_from_slice(message);
        Ok(whole.into())
    }
}

fn write_outside(facts: &mut Writer, outside: Outside) {
    facts.transport(outside.transport);
    facts.address(outside.address);
}

/// An address peers reach over UDP has no link.
fn outside(facts: &mut Reader<'_>) -> Result<Outside, BadEnvelope> {
    let outside = Outside { transport: facts.transport()?, address: facts.address()? };
    if outside.transport.is_reliable() {
        Ok(outside)
    } else {
        Err(BadEnvelope::Facts)
    }
}

fn greeting(facts: &mut Reader<'_>) -> Result<Greeting, BadEnvelope> {
    let count = facts.count()?;
    let holds = (0..count).map(|_| outside(facts)).collect::<Result<_, _>>()?;
    Ok(Greeting { holds })
}

fn came_on(facts: &mut Reader<'_>) -> Result<CameOn, BadEnvelope> {
    let outside = outside(facts)?;
    let peer = if facts.flag()? { Some(Arc::new(identity(facts)?)) } else { None };
    let came = CameOn { outside, peer };
    if came.is_sound() {
        Ok(came)
    } else {
        Err(BadEnvelope::Facts)
    }
}

fn goes_to(facts: &mut Reader<'_>) -> Result<GoesTo, BadEnvelope> {
    let outside = outside(facts)?;
    let peer = if facts.flag()? {
        let name = name(facts)?;
        let last_at = if facts.flag()? { Some(facts.address()?) } else { None };
        Some(PeerAt { name, last_at })
    } else {
        None
    };
    Ok(GoesTo { outside, peer })
}

fn name(facts: &mut Reader<'_>) -> Result<PeerName, BadEnvelope> {
    PeerName::new(facts.text()?).map_err(|_| BadEnvelope::Facts)
}

fn write_identity(facts: &mut Writer, peer: &PeerIdentity) -> Result<(), BadEnvelope> {
    facts.bytes(peer.name.as_str().as_bytes())?;
    facts.address(peer.ends.local);
    facts.address(peer.ends.peer);
    facts.flag(peer.version == TlsVersion::V1_3);
    facts.flag(peer.certificate.is_some());
    let Some(certificate) = &peer.certificate else { return Ok(()) };
    facts.count(certificate.authorities.len())?;
    for authority in &certificate.authorities {
        facts.bytes(authority.as_bytes())?;
    }
    facts.count(certificate.names.len())?;
    for name in &certificate.names {
        facts.bytes(name.as_bytes())?;
    }
    facts.bytes(&certificate.issuer)?;
    facts.bytes(&certificate.serial)?;
    facts.0.extend_from_slice(&certificate.fingerprint);
    Ok(())
}

fn identity(facts: &mut Reader<'_>) -> Result<PeerIdentity, BadEnvelope> {
    let name = name(facts)?;
    let ends = Ends { local: facts.address()?, peer: facts.address()? };
    let version = if facts.flag()? { TlsVersion::V1_3 } else { TlsVersion::V1_2 };
    let certificate = if facts.flag()? { Some(certificate(facts)?) } else { None };
    Ok(PeerIdentity { name, certificate, ends, version })
}

fn certificate(facts: &mut Reader<'_>) -> Result<PeerCertificate, BadEnvelope> {
    let authorities = (0..facts.count()?).map(|_| facts.text().map(Arc::from));
    let authorities = authorities.collect::<Result<_, _>>()?;
    let names = (0..facts.count()?).map(|_| facts.text().map(str::to_string));
    let names = names.collect::<Result<_, _>>()?;
    Ok(PeerCertificate {
        authorities,
        names,
        issuer: facts.bytes()?.to_vec(),
        serial: facts.bytes()?.to_vec(),
        fingerprint: facts.fixed()?,
    })
}

#[cfg(test)]
#[path = "envelope_tests.rs"]
mod tests;
