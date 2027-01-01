//! What a port remembers of the sessions it granted and has not released: an
//! opening of one again is not a second grant, and a side secured by SDES is
//! stated, renewed and checked by what was granted it. At most a bound of
//! them: past it the oldest whose media was never secured is forgotten, and
//! no opening with a secured side is asked of the relay where there is none:
//! it takes its place first.

use std::collections::BTreeMap;

use b2bua::anchor::{RelayKey, SideSecurity, SrtpSuite};
use rtpengine_ng::{CryptoLine, Described, Profile, Side, Stream};
use srtp::{sdes, MasterKey};

/// A party a side was stated at, and the line that states its key, under the
/// tag of the relay's key it was told; none for a plain one.
#[derive(Clone)]
pub(crate) struct Party {
    pub(crate) stream: Stream,
    pub(crate) crypto: Option<CryptoLine>,
    /// Whether the relay answered that it took a statement under that key:
    /// it may have, where it did not answer.
    pub(crate) taken: bool,
}

/// One side of a session.
#[derive(Clone)]
pub(crate) struct Facing {
    /// The relay's port facing the side.
    pub(crate) port: u16,
    pub(crate) security: SideSecurity,
    /// The profile the relay was last asked the side in: its security's, but
    /// while a renewal is unfinished.
    pub(crate) profile: Profile,
    /// The keys granted the side, and given to nobody before.
    pub(crate) keys: Vec<RelayKey>,
    /// The party stated since.
    pub(crate) party: Option<Party>,
}

impl Facing {
    /// A side granted `port` and `keys`, no party stated.
    pub(crate) fn new(port: u16, security: SideSecurity, keys: Vec<RelayKey>) -> Self {
        let profile = profile_of(&security);
        Self { port, security, profile, keys, party: None }
    }

    /// Why `described`, what a reply states of the side, is not what it was
    /// granted: its port, its profile, and every key offered it, or the one
    /// its party was told once that is stated.
    pub(crate) fn strays(&self, described: &Described) -> Option<&'static str> {
        if described.port != self.port {
            return Some("at another port than it was granted");
        }
        if described.profile != Some(self.profile) {
            return Some("in another profile than its own");
        }
        if described.keyed_otherwise {
            return Some("keyed another way than asked");
        }
        let told = self.party.as_ref().and_then(|party| {
            let tag = party.crypto.as_ref()?.tag;
            let keys = self.keys.iter().filter(|key| key.tag == tag).collect::<Vec<_>>();
            Some((keys, party.taken))
        });
        let offered = || are(&described.crypto, &self.keys.iter().collect::<Vec<_>>());
        let as_granted = match told {
            None => offered(),
            Some((told, true)) => are(&described.crypto, &told),
            Some((told, false)) => are(&described.crypto, &told) || offered(),
        };
        (!as_granted).then_some("under other keys than it was granted")
    }
}

/// A session granted.
#[derive(Clone)]
pub(crate) struct Session {
    pub(crate) caller: Facing,
    pub(crate) callee: Facing,
    /// The suites last asked of the relay for a side of it; empty for a
    /// session whose media was never secured.
    pub(crate) suites: Vec<SrtpSuite>,
    /// Whether a renewal began and did not succeed: no side is stated.
    pub(crate) unfinished: bool,
    /// Whether its release was asked, or given up unsent.
    pub(crate) releasing: bool,
}

impl Session {
    pub(crate) fn new(caller: Facing, callee: Facing) -> Self {
        let suites = suites_for(&callee.security, [&caller.security], &[]);
        Self { caller, callee, suites, unfinished: false, releasing: false }
    }

    /// Whether a side of it is, or was, secured: its requests then state a
    /// profile, and its replies are checked.
    pub(crate) fn is_keyed(&self) -> bool {
        !self.suites.is_empty() || self.unfinished
    }

    /// Whether it may be forgotten: its media was never secured, or its
    /// release was asked.
    fn may_go(&self) -> bool {
        !self.is_keyed() || self.releasing
    }

    pub(crate) fn facing(&self, side: Side) -> &Facing {
        match side {
            Side::Caller => &self.caller,
            Side::Callee => &self.callee,
        }
    }

    pub(crate) fn facing_mut(&mut self, side: Side) -> &mut Facing {
        match side {
            Side::Caller => &mut self.caller,
            Side::Callee => &mut self.callee,
        }
    }

    /// The suites a request toward `side` names.
    pub(crate) fn suites_toward(&self, side: Side) -> Vec<&'static str> {
        let security = |side| &self.facing(side).security;
        names(&suites_for(security(side), [security(side.other())], &self.suites))
    }
}

/// The suites of a side of `security`; where it is plain, those of the first
/// of `others` that is secured, else `last`.
pub(crate) fn suites_for<const N: usize>(
    security: &SideSecurity,
    others: [&SideSecurity; N],
    last: &[SrtpSuite],
) -> Vec<SrtpSuite> {
    let mut secured = std::iter::once(security).chain(others).filter_map(SideSecurity::suites);
    secured.next().unwrap_or(last).to_vec()
}

pub(crate) fn names(suites: &[SrtpSuite]) -> Vec<&'static str> {
    suites.iter().map(|suite| suite.name()).collect()
}

/// The profile of a side of `security`.
pub(crate) fn profile_of(security: &SideSecurity) -> Profile {
    match security {
        SideSecurity::Plain => Profile::Avp,
        SideSecurity::Secured { .. } => Profile::Savp,
    }
}

/// Whether `lines` are `keys`, one for one, in order.
fn are(lines: &[CryptoLine], keys: &[&RelayKey]) -> bool {
    let is = |line: &CryptoLine, granted: &RelayKey| {
        line.tag == granted.tag
            && line.suite == granted.key.suite().name()
            && read(line).is_some_and(|key| is_same(&key, &granted.key))
    };
    lines.len() == keys.len() && lines.iter().zip(keys).all(|(line, key)| is(line, key))
}

/// The key `line` states, if it reads as one of its suite.
pub(crate) fn read(line: &CryptoLine) -> Option<MasterKey> {
    let suite = srtp::Suite::from_name(&line.suite)?;
    sdes::read(suite, &line.params).ok().map(|read| read.key)
}

/// Whether two keys are written the same.
pub(crate) fn is_same(one: &MasterKey, other: &MasterKey) -> bool {
    one.suite() == other.suite() && sdes::write(one).as_str() == sdes::write(other).as_str()
}

/// The sessions granted and not released, by name and by age.
pub(crate) struct Sessions {
    held: BTreeMap<String, (u64, Session)>,
    by_age: BTreeMap<u64, String>,
    /// The places taken by openings with a secured side, not granted yet, and
    /// whether a release of each was asked since.
    opening: BTreeMap<String, bool>,
    granted: u64,
    max: usize,
}

impl Sessions {
    /// No session granted, at most `max` remembered, at least one.
    pub(crate) fn new(max: usize) -> Self {
        Self {
            held: BTreeMap::new(),
            by_age: BTreeMap::new(),
            opening: BTreeMap::new(),
            granted: 0,
            max: max.max(1),
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Session> {
        self.held.get(name).map(|(_, session)| session)
    }

    pub(crate) fn get_mut(&mut self, name: &str) -> Option<&mut Session> {
        self.held.get_mut(name).map(|(_, session)| session)
    }

    /// Whether `name` has a place from now on, until it is granted or
    /// [`give_back`](Self::give_back): an older session may be forgotten for
    /// it.
    pub(crate) fn take_place(&mut self, name: &str) -> bool {
        let has =
            self.held.contains_key(name) || self.opening.contains_key(name) || self.make_room();
        if has {
            self.opening.insert(name.to_owned(), false);
        }
        has
    }

    /// The opening of `name` ended: what place it took and was not granted is
    /// free.
    pub(crate) fn give_back(&mut self, name: &str) {
        self.opening.remove(name);
    }

    /// The release of `name` is asked, or given up: nothing more is stated of
    /// it, it may be forgotten, and an opening of it under way goes no
    /// further.
    pub(crate) fn releasing(&mut self, name: &str) {
        if let Some((_, session)) = self.held.get_mut(name) {
            session.releasing = true;
        }
        if let Some(is_released) = self.opening.get_mut(name) {
            *is_released = true;
        }
    }

    /// Whether the release of `name`, being opened, was asked.
    pub(crate) fn is_released(&self, name: &str) -> bool {
        self.opening.get(name).is_some_and(|is_released| *is_released)
    }

    /// Whether there is a place for one more, the oldest session that may be
    /// forgotten going if there was none.
    fn make_room(&mut self) -> bool {
        if self.held.len().saturating_add(self.opening.len()) < self.max {
            return true;
        }
        let oldest = self.forgettable().and_then(|age| self.by_age.remove(&age));
        oldest.is_some_and(|oldest| self.held.remove(&oldest).is_some())
    }

    /// The secured sessions held: none is forgotten for another.
    pub(crate) fn secured_held(&self) -> u64 {
        let held = self.held.values().filter(|(_, session)| !session.may_go()).count();
        u64::try_from(held).unwrap_or(u64::MAX)
    }

    /// The oldest session that may be forgotten.
    fn forgettable(&self) -> Option<u64> {
        let may_go = |name: &String| self.get(name).is_none_or(Session::may_go);
        self.by_age.iter().find(|(_, name)| may_go(name)).map(|(age, _)| *age)
    }

    /// Whether `session`, granted as `name`, is a new grant: none of that
    /// name was remembered. It is from now on, if there is room.
    pub(crate) fn grant(&mut self, name: &str, session: Session) -> bool {
        if let Some((_, held)) = self.held.get_mut(name) {
            *held = session;
            return false;
        }
        if self.opening.remove(name).is_none() && !self.make_room() {
            return true;
        }
        self.granted = self.granted.wrapping_add(1);
        self.held.insert(name.to_owned(), (self.granted, session));
        self.by_age.insert(self.granted, name.to_owned());
        true
    }

    /// `name` is released: an opening of it after is a new grant.
    pub(crate) fn release(&mut self, name: &str) {
        if let Some((age, _)) = self.held.remove(name) {
            self.by_age.remove(&age);
        }
    }
}
