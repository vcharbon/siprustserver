//! The keys of a test's sessions: each side opened in the clear or secured, and
//! stated as its controller would, and the parties' own SRTP at the other end.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use media_harness::player::SecuredMedia;
use media_relay::{ExpectFarFailure, GrantedKey, RelayHandle, StatedKeys};
use media_relay_core::{FarAddress, FarChange, PortPair, SessionId, Side};
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use srtp::{sdes, MasterKey, Suite};

/// How the sides of a test's sessions cross.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Media {
    #[default]
    Clear,
    Secured,
}

/// The suite the sides of a test are secured under, unless it states its own.
pub const SUITE: Suite = Suite::AesCm128HmacSha1_80;

/// The test run in the clear, then with every side of its sessions secured.
macro_rules! on_both {
    ($($name:ident),+ $(,)?) => {
        $(on_both!(#[tokio::test(start_paused = true)] $name);)+
    };
    (#[$runs:meta] $name:ident) => {
        mod $name {
            use crate::keyring::Media;

            #[$runs]
            async fn in_the_clear() {
                super::$name(Media::Clear).await;
            }

            #[$runs]
            async fn secured() {
                super::$name(Media::Secured).await;
            }
        }
    };
}
pub(crate) use on_both;

type SideId = (SessionId, bool);

fn id(session: SessionId, side: Side) -> SideId {
    (session, side == Side::B)
}

/// A secured side as its controller has it.
#[derive(Clone)]
struct Keyed {
    granted: GrantedKey,
    party: Arc<MasterKey>,
    /// Where it was last stated.
    at: Option<SocketAddr>,
}

/// The controller of a test's sessions, and its parties' key exchanges.
#[derive(Default)]
pub struct Keyring {
    media: Media,
    sides: Mutex<BTreeMap<SideId, Keyed>>,
    parties: Mutex<BTreeMap<SocketAddr, SecuredMedia>>,
    drawn: Mutex<u8>,
}

impl Keyring {
    pub fn new(media: Media) -> Self {
        Self { media, ..Self::default() }
    }

    /// What a side is asked to be keyed under.
    pub fn suites(&self) -> &'static [Suite] {
        if self.media == Media::Secured {
            &[SUITE]
        } else {
            &[]
        }
    }

    /// The SRTP of the party at `addr`, which speaks under no key yet; `None`
    /// in the clear.
    pub fn party(&self, addr: &str) -> Option<SecuredMedia> {
        let secured = self.media == Media::Secured;
        let at = addr.parse().unwrap();
        secured.then(|| self.parties.lock().unwrap().entry(at).or_default().clone())
    }

    /// Both keys of `side` of `session`: the relay's, then its party's.
    pub fn keys(&self, session: SessionId, side: Side) -> Option<[Arc<MasterKey>; 2]> {
        let keyed = self.sides.lock().unwrap().get(&id(session, side)).cloned();
        keyed.map(|keyed| [keyed.granted.key, keyed.party])
    }

    /// `side` of `session` opened under `name`.
    pub async fn open(
        &self,
        relay: &RelayHandle,
        session: SessionId,
        name: &str,
        side: Side,
    ) -> PortPair {
        let grant = relay.open_secured(session, name, side, self.suites()).await.unwrap();
        if let Some(granted) = grant.keys.into_iter().next() {
            self.granted(session, side, granted);
        }
        grant.ports
    }

    /// `side` of `session` secured anew, its party's key kept as its controller
    /// keeps it.
    pub async fn renew(&self, relay: &RelayHandle, session: SessionId, side: Side) {
        let granted = relay.renew(session, side, &[SUITE]).await.unwrap().remove(0);
        self.granted(session, side, granted);
    }

    fn granted(&self, session: SessionId, side: Side, granted: GrantedKey) {
        let mut sides = self.sides.lock().unwrap();
        let held = sides.get(&id(session, side)).cloned();
        let keyed = match held {
            Some(held) if held.granted.key.is_same_key(&granted.key) => return,
            Some(held) => Keyed { granted, ..held },
            None => Keyed { granted, party: Arc::new(self.party_key()), at: None },
        };
        sides.insert(id(session, side), keyed);
    }

    fn party_key(&self) -> MasterKey {
        let mut drawn = self.drawn.lock().unwrap();
        *drawn += 1;
        party_key(SUITE, *drawn)
    }

    /// `side` of `session` stated at `far`, the party there told its keys.
    pub async fn state(
        &self,
        relay: &RelayHandle,
        session: SessionId,
        side: Side,
        far: FarAddress,
    ) -> Result<FarChange, ExpectFarFailure> {
        self.state_notifying(relay, session, side, far, None).await
    }

    /// [`state`](Self::state), the session's notices addressed to `notices`.
    pub async fn state_notifying(
        &self,
        relay: &RelayHandle,
        session: SessionId,
        side: Side,
        far: FarAddress,
        notices: Option<&str>,
    ) -> Result<FarChange, ExpectFarFailure> {
        let held = self.sides.lock().unwrap().get(&id(session, side)).cloned();
        let Some(keyed) = held else {
            return relay.expect_far_notifying(session, side, far, notices).await;
        };
        let (granted, party) = (&keyed.granted, keyed.party.clone());
        let keys = StatedKeys { tag: granted.tag, ours: granted.key.clone(), party };
        let keys = (!far.rtp.ip().is_unspecified()).then_some(keys);
        let stated = relay.expect_secured_far(session, side, far, keys, notices).await?;
        self.told(far.rtp, &keyed);
        let moved = Keyed { at: Some(far.rtp), ..keyed };
        self.sides.lock().unwrap().insert(id(session, side), moved);
        Ok(stated)
    }

    /// The party at `at` speaks and hears under the keys of `keyed`, from its
    /// start where it is not there already.
    fn told(&self, at: SocketAddr, keyed: &Keyed) {
        let Some(party) = self.parties.lock().unwrap().get(&at).cloned() else { return };
        if keyed.at != Some(at) {
            party.send_anew(copy(&keyed.party));
        }
        party.hear_anew(copy(&keyed.granted.key));
    }
}

/// The key `key` is, for a context of its own.
pub fn copy(key: &MasterKey) -> MasterKey {
    sdes::read(key.suite(), sdes::write(key).as_str()).unwrap().key
}

/// The `n`th key of a test's parties.
pub fn party_key(suite: Suite, n: u8) -> MasterKey {
    let octets: Vec<u8> = (0..suite.key_len() + suite.salt_len()).map(|i| i as u8 ^ n).collect();
    let (key, salt) = octets.split_at(suite.key_len());
    MasterKey::new(suite, key, salt).unwrap()
}

/// A PCMU packet of `len` bytes that carries `number`, which numbers it.
pub fn numbered(number: u32, len: usize) -> Vec<u8> {
    let header = RtpHeader {
        marker: false,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(number as u16),
        timestamp: Timestamp::new(number.wrapping_mul(160)),
        ssrc: Ssrc::new(0x1234),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut payload = vec![0x80; len - 12];
    payload[..4].copy_from_slice(&number.to_be_bytes());
    let mut packet = vec![0; len];
    header.write(&payload, &mut packet).unwrap();
    packet
}

/// The number [`numbered`] gave `packet`.
pub fn number_of(packet: &[u8]) -> u32 {
    u32::from_be_bytes(packet[12..16].try_into().unwrap())
}
