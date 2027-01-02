//! The keys the relay drew for the sides of a session: what an opening repeated
//! is answered, and what a statement is judged by.
//!
//! A key is drawn from the operating system for one side of one session, in two
//! copies: one the controller is granted, one the media owner seals under, whose
//! only context takes it. A statement names ours and is compared with what was
//! granted; the key it carries is never used.

use std::net::IpAddr;
use std::sync::Arc;

use media_relay_core::{OurKey, PortPair, Side, SideSecurity};
use srtp::{KeyIdentity, MasterKey, Suite};
use zeroize::Zeroizing;

use crate::handle::{ExpectFarFailure, NoKey};

/// The keys drawn for one session, each known for its life: provisional.
/// About a day of both sides renewed under three suites each 45 s, and 240 KiB.
const MAX_DRAWN: usize = 12_288;

/// The bytes of the longest key and salt of a suite.
const KEYING_MAX: usize = 46;

/// A key the relay drew for one side of one session, and seals under toward the
/// side's party. Its `tag` names it among the side's: none had it before.
#[derive(Debug, Clone)]
pub struct GrantedKey {
    pub tag: u32,
    pub key: Arc<MasterKey>,
}

/// What a side is granted: the IP of its interface, its ports there, and a key
/// for each suite it was asked under, in that order; none for a side in the clear.
#[derive(Debug, Clone)]
pub struct SideGrant {
    pub ip: IpAddr,
    pub ports: PortPair,
    pub keys: Vec<GrantedKey>,
}

/// The keys a statement gives a secured side.
#[derive(Debug, Clone)]
pub struct StatedKeys {
    /// The tag of ours, and the key as it was granted.
    pub tag: u32,
    pub ours: Arc<MasterKey>,
    /// The party's own.
    pub party: Arc<MasterKey>,
}

/// How a statement says its side is secured.
#[derive(Debug, Clone)]
pub(crate) enum StatedSecurity {
    Plain,
    /// SRTP under these keys; `None`: the side is closed.
    Secured(Option<StatedKeys>),
}

/// The keys of a session's two sides.
#[derive(Debug, Default)]
pub(crate) struct Grants {
    a: Vec<GrantedKey>,
    b: Vec<GrantedKey>,
    /// Every key drawn for the session, those no side holds any more included.
    drawn: Vec<KeyIdentity>,
    /// The last tag given in the session.
    tagged: u32,
}

/// Keys drawn: those to grant, and how the side then crosses.
pub(crate) struct Drawn {
    pub(crate) granted: Vec<GrantedKey>,
    pub(crate) security: SideSecurity,
}

impl Drawn {
    /// A key for each of `suites`, tagged from above `tagged`.
    fn of(suites: &[Suite], tagged: u32) -> Result<Self, NoKey> {
        if suites.is_empty() {
            return Ok(Self { granted: Vec::new(), security: SideSecurity::Plain });
        }
        let (mut granted, mut ours) = (Vec::new(), Vec::new());
        let mut tag = tagged;
        for suite in suites {
            tag = tag.checked_add(1).ok_or(NoKey)?;
            let [key, same] = twice_drawn(*suite)?;
            granted.push(GrantedKey { tag, key: Arc::new(key) });
            ours.push(OurKey { tag, key: same });
        }
        Ok(Self { granted, security: SideSecurity::Secured(ours) })
    }
}

/// One key of `suite`, in two copies.
fn twice_drawn(suite: Suite) -> Result<[MasterKey; 2], NoKey> {
    let mut bytes = Zeroizing::new([0; KEYING_MAX]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| NoKey)?;
    let (key, rest) = bytes.split_at_checked(suite.key_len()).ok_or(NoKey)?;
    let salt = rest.get(..suite.salt_len()).ok_or(NoKey)?;
    let one = || MasterKey::new(suite, key, salt).map_err(|_| NoKey);
    Ok([one()?, one()?])
}

impl Grants {
    pub(crate) fn of(&self, side: Side) -> &[GrantedKey] {
        match side {
            Side::A => &self.a,
            Side::B => &self.b,
        }
    }

    /// A key for each of `suites`, refused past [`MAX_DRAWN`] for the session.
    pub(crate) fn draw(&self, suites: &[Suite]) -> Result<Drawn, NoKey> {
        if self.drawn.len().saturating_add(suites.len()) > MAX_DRAWN {
            return Err(NoKey);
        }
        Drawn::of(suites, self.tagged)
    }

    /// `side` holds the keys of `drawn`, and no other.
    pub(crate) fn grant(&mut self, side: Side, drawn: Vec<GrantedKey>) {
        self.drawn.extend(drawn.iter().map(|granted| KeyIdentity::of(&granted.key)));
        self.tagged = drawn.iter().map(|key| key.tag).fold(self.tagged, u32::max);
        match side {
            Side::A => self.a = drawn,
            Side::B => self.b = drawn,
        }
    }

    /// Whether `side` holds a key for each of `suites`, in that order, and no
    /// other.
    pub(crate) fn serves(&self, side: Side, suites: &[Suite]) -> bool {
        self.of(side).iter().map(|granted| granted.key.suite()).eq(suites.iter().copied())
    }

    /// Whether a statement of `side` says it is secured as it is, under a key it
    /// was granted, its party's own being none ever drawn for the session.
    pub(crate) fn judge(
        &self,
        side: Side,
        security: &StatedSecurity,
    ) -> Result<(), ExpectFarFailure> {
        let secured = !self.of(side).is_empty();
        let keys = match security {
            _ if secured != matches!(security, StatedSecurity::Secured(_)) => {
                return Err(ExpectFarFailure::SecuredOtherwise(side));
            }
            StatedSecurity::Plain | StatedSecurity::Secured(None) => return Ok(()),
            StatedSecurity::Secured(Some(keys)) => keys,
        };
        let granted = |key: &GrantedKey| key.tag == keys.tag && key.key.is_same_key(&keys.ours);
        if !self.of(side).iter().any(granted) {
            return Err(ExpectFarFailure::NotGranted(keys.tag));
        }
        let party = KeyIdentity::of(&keys.party);
        if self.drawn.iter().fold(false, |ours, drawn| ours | (*drawn == party)) {
            return Err(ExpectFarFailure::OwnKey);
        }
        Ok(())
    }
}
