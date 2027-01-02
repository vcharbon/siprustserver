//! The media port: what the worker asks of a media relay and what the relay
//! answers. [`Open`] is awaited at a call's opening; each [`AnchorCommand`]
//! is sent with no call waiting on it; [`AnchorPort::list`] and
//! [`AnchorPort::probe`] read what the relay holds.

use std::collections::BTreeSet;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use srtp::{sdes, MasterKey};

use super::statistics::SideStatistics;
use super::{AnchorCommand, AnchorSideId, SideSecurity, Unbuilt};

/// Open the session `session` of two sides on the relay pair `pair`: the
/// session allocated if the relay holds none of that name, its grant
/// answered again if it does. A far address stated before an `Open`, a
/// repeated one included, may not stand after it: the controller states
/// both sides after every `Open`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub session: String,
    pub pair: String,
    /// The side facing the a-leg.
    pub caller: OpenSide,
    /// The side facing every leg the stack dials.
    pub callee: OpenSide,
}

impl Open {
    /// The session `session` on `pair`, each side on the relay's own choice
    /// of interface.
    pub fn new(session: impl Into<String>, pair: impl Into<String>) -> Self {
        Self {
            session: session.into(),
            pair: pair.into(),
            caller: OpenSide::default(),
            callee: OpenSide::default(),
        }
    }
}

impl Open {
    /// Whether a side is asked secured.
    pub fn is_secured(&self) -> bool {
        [&self.caller, &self.callee].iter().any(|side| side.security.suites().is_some())
    }

    /// Whether `keys` are what this opening asks: for each secured side one
    /// key at least and one for each suite it asks, in that order, and none for a plain one;
    /// no key twice, on either side, and no two of a side under one name.
    pub fn keyed_by(&self, keys: &GrantedKeys) -> bool {
        let sides = [(&self.caller, &keys.caller), (&self.callee, &keys.callee)];
        let as_asked = sides.iter().all(|(side, granted)| as_asked(&side.security, granted));
        let all: Vec<&RelayKey> = keys.caller.iter().chain(&keys.callee).collect();
        as_asked && distinct(&all)
    }
}

/// Renew the keys of one side of the session `session`: the side carries
/// `security` from now on, under keys never given before, its address and
/// every other thing it was opened with unchanged. It carries nothing, in
/// the clear or not, from the renewal until it is stated again, and a
/// statement naming a key it had before is refused. The other side keeps
/// its keys. The controller sends no command naming the session while a
/// renewal of it runs, then states each side that holds a party again, the
/// renewed one first where both do. A renewal refused, or not answered,
/// leaves the side as it was or carrying nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renew {
    pub session: String,
    pub side: AnchorSideId,
    pub security: SideSecurity,
}

impl Renew {
    /// Whether `keys` are what this renewal asks: one for each suite, in
    /// that order, none for a plain side, no key and no name twice.
    pub fn keyed_by(&self, keys: &[RelayKey]) -> bool {
        as_asked(&self.security, keys) && distinct(&keys.iter().collect::<Vec<_>>())
    }
}

/// Whether `granted` holds one key at least and one for each suite `security`
/// asks, in that order, no two under one name; none for a plain side.
fn as_asked(security: &SideSecurity, granted: &[RelayKey]) -> bool {
    let asked = security.suites().unwrap_or_default().iter().map(|suite| suite.name());
    let names: HashSet<u32> = granted.iter().map(|key| key.tag).collect();
    asked.eq(granted.iter().map(|key| key.key.suite().name()))
        && names.len() == granted.len()
        && security.suites().is_some() != granted.is_empty()
}

/// Whether no key of `keys` is there twice.
fn distinct(keys: &[&RelayKey]) -> bool {
    let written: HashSet<String> =
        keys.iter().map(|key| sdes::write(&key.key).as_str().to_string()).collect();
    written.len() == keys.len()
}

/// What an [`Open`] asks of one side: fixed for the session's life, but its
/// security, which a [`Renew`] restates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenSide {
    /// The relay interface the side is opened on; `None`: the relay's
    /// choice.
    pub interface: Option<String>,
    pub streams: Option<Unbuilt>,
    /// How the relay carries the media of the side's party. A side is never
    /// granted otherwise than it is asked.
    pub security: SideSecurity,
    pub codecs: Option<Unbuilt>,
    pub ice: Option<Unbuilt>,
    pub dtls: Option<Unbuilt>,
}

/// What the relay granted a session: where it receives each side's party,
/// and the keys it protects under toward each secured one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorGrant {
    /// Where the relay receives the caller.
    pub caller: SocketAddr,
    /// Where the relay receives every party the call dials.
    pub callee: SocketAddr,
    pub keys: GrantedKeys,
}

impl AnchorGrant {
    /// The grant of two plain sides, received at `caller` and at `callee`.
    pub fn plain(caller: SocketAddr, callee: SocketAddr) -> Self {
        Self { caller, callee, keys: GrantedKeys::default() }
    }
}

/// The keys a relay granted each side of a session: for a secured side one
/// for each suite asked, in the order asked, drawn at random for that side of that session and
/// given to no other; for a plain side none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantedKeys {
    pub caller: Vec<RelayKey>,
    pub callee: Vec<RelayKey>,
}

/// A key a relay drew for one side of a session. Two are equal where they
/// are one key held once.
#[derive(Debug, Clone)]
pub struct RelayKey {
    /// The relay's own name for the key, among the side's: a command that
    /// takes the key into use states it again
    /// ([`FarKeys::relay_tag`](super::FarKeys::relay_tag)).
    pub tag: u32,
    pub key: Arc<MasterKey>,
}

impl PartialEq for RelayKey {
    fn eq(&self, other: &Self) -> bool {
        self.tag == other.tag && Arc::ptr_eq(&self.key, &other.key)
    }
}

impl Eq for RelayKey {}

/// The relay granted no session; the text says why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("media relay refused: {0}")]
pub struct AnchorRefused(pub String);

/// The relay was not reached, or did not answer: a command sent may or may
/// not have taken effect.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("media relay unreachable: {0}")]
pub struct Unreachable(pub String);

/// What the relay answered a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A far address or an unaddressed side was taken, or changed nothing.
    Taken,
    /// The session is released; what it carried until then.
    Released(SessionReport),
    /// The relay held no session of that name: a repeated release, one of a
    /// session never opened, or a command on a session gone.
    NotHeld,
    /// The relay refused the command, and changed nothing; the text says
    /// why.
    Refused(String),
}

/// What a released session carried, side by side; `None`: a side never
/// allocated, or not reported. A report of no side is a release the relay
/// reported nothing of.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionReport {
    pub caller: Option<SideReport>,
    pub callee: Option<SideReport>,
}

/// What one side of a session carried: `received` from its party, `sent` to
/// it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct SideReport {
    pub received: Tally,
    pub sent: Tally,
    /// What more the relay knows of it; `None`: nothing.
    #[serde(flatten)]
    pub statistics: Option<Box<SideStatistics>>,
}

/// Datagrams and their bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Tally {
    pub packets: u64,
    pub bytes: u64,
}

/// What a relay holds and held, for a test's leak check: the names of the
/// sessions it holds now, and how many named sessions it granted and
/// released over its life.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Probe {
    pub held: BTreeSet<String>,
    pub granted: u64,
    pub released: u64,
}

/// A media relay pair as the worker drives it. A session is known by its
/// name alone: an [`Open`] repeated under one name answers the grant it
/// gave, and a command naming it is taken from any port on the same pair,
/// whichever port opened it. Where relays behind the port differ:
/// `docs/glossary/media-relays-compared.md`.
#[async_trait]
pub trait AnchorPort: Send + Sync {
    /// The name of the relay pair this port drives: the anchor slot of every
    /// call it holds a session for names it, from the call's creation write.
    fn pair(&self) -> &str;

    /// Open the session `open` names.
    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused>;

    /// Renew the keys of a side ([`Renew`]): the keys granted, one for each
    /// suite asked, in that order. A port whose relay secures media serves it;
    /// one that wraps another forwards it.
    async fn renew(&self, renew: &Renew) -> Result<Vec<RelayKey>, AnchorRefused> {
        Err(AnchorRefused(format!("no key of {:?} is renewed", renew.side)))
    }

    /// Send `command` and answer what the relay made of it.
    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable>;

    /// The worker gave up the release of `session` past its bounds, sent or
    /// not, and sends nothing more of it: the reconciliation or the relay's
    /// timeouts take the session, and a port that remembers it may forget it.
    /// It answers at once. A port that wraps another tells it.
    fn release_given_up(&self, _session: &str) {}

    /// The names of the sessions the relay pair holds.
    async fn list(&self) -> Result<BTreeSet<String>, Unreachable>;

    /// What the relay pair holds and held ([`Probe`]).
    async fn probe(&self) -> Result<Probe, Unreachable>;

    /// Whether the relay can learn a side's source: a [`super::Far`] of
    /// [`super::MediaSource::Learned`] takes effect as stated there. A port
    /// that answers `false` holds the stated address whatever the source,
    /// so a host gives it no route stating a learned side. A port that
    /// wraps another answers what the wrapped one answers.
    fn learns_sources(&self) -> bool {
        false
    }

    /// Whether the relay can secure a side's media with SRTP keyed by the
    /// descriptions (RFC 4568). A worker given one that can seals every key a
    /// message states (ADR-0095), and is not replicated. A port that wraps another
    /// answers what the wrapped one answers.
    fn secures_media(&self) -> bool {
        false
    }
}
