//! The port's commands of a session with a side secured by SDES (RFC 4568):
//! its opening, a side stated, a side's keys renewed. Each is a sequence of
//! requests rtpengine 26.3.1.5 was proved by; no other is sent.
//!
//! The relay ends the SRTP of each side and keeps its key for as long as no
//! request names another, whatever it is asked: a party stated under a
//! second of the keys it was offered is spoken to under one nobody was told
//! of, and a session that is offered anew keeps some of its keys. So a party
//! once told a key is stated under no other, and a renewal goes through the
//! plain profile, which drops them all, the side emptied first, or the relay
//! would speak to the party it leaves in the clear. An `offer` of a call-id
//! the relay does not hold creates a session: a renewal begins by an
//! `answer`, which it refuses, and deletes a session released meanwhile.
//!
//! A reply describes the side its request went to. One that describes a
//! side in another profile, at another port or under another key than it was
//! granted refuses an opening or a renewal; on a statement the session is
//! deleted and answered not held, so its call ends.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use b2bua::anchor::{
    AnchorGrant, AnchorRefused, Answer, Far, FarSecurity, GrantedKeys, MediaSource, Open, RelayKey,
    Renew, SideSecurity, Unreachable,
};
use lock_poison::Recoveries;
use rtpengine_ng::reply::{self, Outcome};
use rtpengine_ng::{
    frame, secured, CryptoLine, Described, Direction, Profile, Request, Side, Slot,
};
use srtp::sdes;
use zeroize::Zeroizing;

use crate::counters::Counters;
use crate::port::{direction_of, learning_of, side_of, Queried, RtpenginePort};
use crate::sessions::{
    is_same, names, profile_of, read, suites_for, Facing, Party, Session, Sessions,
};

/// The lock of what the relay granted, the port's one.
static LOCKS: Recoveries<1> = Recoveries::new(["rtpengine_grants"]);

/// What a statement of a side comes to, before any request.
enum Statement {
    /// The session secures nothing: the request is the plain one.
    Plain,
    /// The request to send.
    Of(Request),
    /// Nothing is sent.
    Unsent(Answer),
}

fn refused<T>(why: impl Into<String>) -> Result<T, AnchorRefused> {
    Err(AnchorRefused(why.into()))
}

/// The keys `described` states, one for each of its lines.
fn keys_of(described: &Described) -> Option<Vec<RelayKey>> {
    let key = |line: &CryptoLine| Some(RelayKey { tag: line.tag, key: read(line)?.into() });
    described.crypto.iter().map(key).collect()
}

/// The side `described` grants a party of `security`, if it is so: in its
/// profile, keyed no other way, by one line for each suite asked, in order,
/// under a tag of its own.
fn granted(described: &Described, security: &SideSecurity) -> Result<Facing, AnchorRefused> {
    let profile = profile_of(security);
    if described.profile != Some(profile) || described.keyed_otherwise {
        return refused(format!("rtpengine granted no side of {} alone", profile.name()));
    }
    let asked = security.suites().unwrap_or_default().iter().map(|suite| suite.name());
    let suites = described.crypto.iter().map(|line| line.suite.as_str());
    let tags: BTreeSet<u32> = described.crypto.iter().map(|line| line.tag).collect();
    if !asked.eq(suites) || tags.len() != described.crypto.len() {
        return refused("rtpengine granted other keys than one for each suite asked");
    }
    match keys_of(described) {
        Some(keys) => Ok(Facing::new(described.port, security.clone(), keys)),
        None => refused("rtpengine granted a key that does not read"),
    }
}

/// `far` as the relay is asked it, if the session stands for it, and the
/// party it then states.
fn statement(session: &Session, far: &Far) -> Result<(Request, Option<Party>), &'static str> {
    if session.unfinished {
        return Err("the session's renewal is not finished");
    }
    let side = side_of(far.side);
    let facing = session.facing(side);
    let stream = rtpengine_ng::Stream {
        rtp: far.rtp,
        rtcp: far.rtcp,
        direction: direction_of(far.direction),
    };
    let mut source = far.source;
    let told = facing.party.as_ref();
    let party = match (&far.security, facing.profile) {
        (FarSecurity::Plain, Profile::Avp) => Some(Party { stream, crypto: None, taken: false }),
        (FarSecurity::Secured(Some(keys)), Profile::Savp) => {
            let (party, ours) = keys.both().ok_or("a key of the side is not at hand")?;
            let is_granted = |key: &RelayKey| {
                let is_named = key.tag == keys.relay_tag;
                is_named && key.key.suite().name() == keys.suite.name() && is_same(&key.key, ours)
            };
            if !facing.keys.iter().any(is_granted) || party.suite() != ours.suite() {
                return Err("the key of the side is none it was granted");
            }
            let before = told.and_then(|told| told.crypto.as_ref().map(|line| (line, told.taken)));
            if before.is_some_and(|(line, _)| line.tag != keys.relay_tag) {
                return Err("the side was stated under another of its keys");
            }
            let crypto = CryptoLine {
                tag: keys.relay_tag,
                suite: keys.suite.name().to_owned(),
                params: Zeroizing::new(sdes::write(party).as_str().to_owned()),
            };
            let taken = before.is_some_and(|(_, taken)| taken);
            Some(Party { stream, crypto: Some(crypto), taken })
        }
        (FarSecurity::Secured(None), Profile::Savp) => {
            source = MediaSource::Stated;
            told.cloned().map(|mut told| {
                told.stream.direction = Direction::Inactive;
                told
            })
        }
        _ => return Err("the side is secured otherwise"),
    };
    let sdp = match &party {
        Some(Party { stream, crypto, .. }) => {
            secured::of_party(stream, facing.profile, crypto.as_ref())
        }
        None => secured::of_nobody(facing.profile, Direction::Inactive),
    };
    let toward = side.other();
    let request = Request::answer(&far.session, side, &sdp, party.is_none())
        .learning(learning_of(source))
        .secured(&session.suites_toward(toward), session.facing(toward).profile);
    Ok((request, party))
}

/// The place of a session being opened, among those the port remembers: its
/// own once granted, and free when this is dropped before.
pub(crate) struct Place<'a> {
    port: &'a RtpenginePort,
    session: &'a str,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.port.sessions(|sessions| sessions.give_back(self.session));
    }
}

impl RtpenginePort {
    /// A place for `session`, about to be opened with a secured side.
    pub(crate) fn place<'a>(&'a self, session: &'a str) -> Result<Place<'a>, AnchorRefused> {
        if self.sessions(|sessions| sessions.take_place(session)) {
            Ok(Place { port: self, session })
        } else {
            refused("every session remembered is secured: none may be forgotten")
        }
    }

    pub(crate) fn sessions<T>(&self, act: impl FnOnce(&mut Sessions) -> T) -> T {
        act(&mut LOCKS.mutex(&self.sessions, "rtpengine_grants"))
    }

    /// The grant of `open` where a session of its name is remembered and any
    /// of its sides is, or is asked, secured: the one it was given, while the
    /// relay holds it. `None`: it is to be opened.
    pub(crate) async fn opened(
        &self,
        open: &Open,
        granted: impl Fn(&Session) -> AnchorGrant,
    ) -> Result<Option<AnchorGrant>, AnchorRefused> {
        let asks = [&open.caller, &open.callee].iter().any(|side| side.security.suites().is_some());
        let held = self.sessions(|sessions| sessions.get(&open.session).cloned());
        let Some(held) = held.filter(|held| asks || held.is_keyed()) else { return Ok(None) };
        let as_held = held.caller.security == open.caller.security
            && held.callee.security == open.callee.security;
        if !as_held || held.unfinished {
            return refused("the session is held, opened otherwise");
        }
        match self.queried(&open.session).await? {
            Queried::Held(_) => Ok(Some(granted(&held))),
            Queried::Refused(reason) => refused(reason),
            Queried::Gone => {
                self.let_go(&open.session);
                Ok(None)
            }
        }
    }

    /// The sides of `open`, one of them secured, the relay's interfaces
    /// `interfaces`: granted as asked, or refused, the session having its
    /// [`Place`]. Its second request may be an `offer`, which makes a session
    /// the relay does not hold: it is not sent once a release was asked.
    pub(crate) async fn open_secured(
        &self,
        open: &Open,
        interfaces: Option<[&str; 2]>,
    ) -> Result<Session, AnchorRefused> {
        let (caller, callee) = (&open.caller.security, &open.callee.security);
        let suites = |side, other| names(&suites_for(side, [other], &[]));
        let (of_caller, of_callee) = (profile_of(caller), profile_of(callee));
        let nobody = secured::of_nobody(of_caller, Direction::SendRecv);
        let offer = Request::offer(&open.session, &nobody, interfaces, true)
            .secured(&suites(callee, caller), of_callee);
        let at_callee = granted(&self.described(offer).await?, callee)?;
        if self.sessions(|sessions| sessions.is_released(&open.session)) {
            return refused("the session was released");
        }
        let nobody = secured::of_nobody(of_callee, Direction::SendRecv);
        let second = match of_caller {
            Profile::Avp => Request::answer(&open.session, Side::Callee, &nobody, true),
            Profile::Savp => Request::offer_within(&open.session, Side::Callee, &nobody, true),
        };
        let second = second.secured(&suites(caller, callee), of_caller);
        let at_caller = granted(&self.described(second).await?, caller)?;
        let keys = GrantedKeys { caller: at_caller.keys.clone(), callee: at_callee.keys.clone() };
        if !open.keyed_by(&keys) {
            return refused("rtpengine granted one key twice");
        }
        Ok(Session::new(at_caller, at_callee))
    }

    /// What the reply of `request` describes, awaited as an opening's.
    async fn described(&self, request: Request) -> Result<Described, AnchorRefused> {
        self.opening(self.calling_back(request), secured::described).await
    }

    /// The keys of `renew`'s side renewed: the side emptied, offered in the
    /// plain profile, then in the secured one if it is asked so.
    pub(crate) async fn renewed(&self, renew: &Renew) -> Result<Vec<RelayKey>, AnchorRefused> {
        let (name, side) = (renew.session.as_str(), side_of(renew.side));
        let held = self.sessions(|sessions| {
            let session = sessions.get_mut(name).filter(|session| !session.releasing)?;
            session.unfinished = true;
            Some(session.clone())
        });
        let Some(held) = held else { return refused("the session is not held") };
        self.forget(name);
        let _forgets = self.forgets(name);
        let (facing, other) = (held.facing(side), held.facing(side.other()));
        let last = facing.security.suites().unwrap_or(&held.suites);
        let wanted = suites_for(&renew.security, [], last);
        let wanted = if wanted.is_empty() { held.suites.clone() } else { wanted };
        let toward_other = names(&suites_for(&other.security, [&renew.security], last));

        let nobody = secured::of_nobody(facing.profile, Direction::Inactive);
        let emptied =
            Request::answer(name, side, &nobody, true).secured(&toward_other, other.profile);
        let described = self.described(emptied).await.inspect_err(|refusal| {
            if refusal.0 == reply::UNKNOWN_CALL {
                self.let_go(name);
            }
        })?;
        if let Some(why) = other.strays(&described) {
            return refused(format!("rtpengine describes the other side {why}"));
        }

        let stays = other.party.as_ref().filter(|_| other.profile == Profile::Savp);
        let sdp = match stays {
            Some(Party { stream, .. }) => {
                let stream = rtpengine_ng::Stream { direction: Direction::Inactive, ..*stream };
                secured::of_party(&stream, other.profile, None)
            }
            None => secured::of_nobody(other.profile, Direction::Inactive),
        };
        let offer = |toward| {
            Request::offer_within(name, side.other(), &sdp, stays.is_none())
                .secured(&names(&wanted), toward)
        };
        let plain = self.offered(name, side, offer(Profile::Avp)).await?;
        let renewed = Facing::new(facing.port, SideSecurity::Plain, Vec::new());
        if let Some(why) = renewed.strays(&plain) {
            return refused(format!("rtpengine describes the side emptied {why}"));
        }
        self.sessions(|sessions| {
            if let Some(session) = sessions.get_mut(name) {
                session.facing_mut(side).profile = Profile::Avp;
            }
        });
        let renewed = match profile_of(&renew.security) {
            Profile::Avp => renewed,
            Profile::Savp => {
                let secured = self.offered(name, side, offer(Profile::Savp)).await?;
                let renewed = granted(&secured, &renew.security)?;
                let known = || facing.keys.iter().chain(&other.keys);
                let is_known = |key: &RelayKey| known().any(|old| is_same(&old.key, &key.key));
                if renewed.port != facing.port || !renew.keyed_by(&renewed.keys) {
                    return refused("rtpengine renewed the side otherwise than asked");
                }
                if renewed.keys.iter().any(is_known) {
                    return refused("rtpengine granted a key the session had before");
                }
                renewed
            }
        };
        let keys = renewed.keys.clone();
        let is_held = self.sessions(|sessions| {
            let Some(session) = sessions.get_mut(name) else { return false };
            *session.facing_mut(side) = renewed;
            session.suites = wanted;
            session.unfinished = false;
            true
        });
        if is_held {
            Ok(keys)
        } else {
            refused("the session was released")
        }
    }

    /// What the reply of `offer` describes, an offer toward `side` of the
    /// session `name`: none is sent of a session released, and one the
    /// release came before is deleted again.
    async fn offered(
        &self,
        name: &str,
        side: Side,
        offer: Request,
    ) -> Result<Described, AnchorRefused> {
        let is_held =
            || self.sessions(|all| all.get(name).is_some_and(|session| !session.releasing));
        if !is_held() {
            return refused("the session was released");
        }
        let described = self.described(offer).await;
        if !is_held() {
            let deleted = self.release(name).await;
            tracing::debug!(?side, answered = deleted.is_ok(), "rtpengine: a late offer deleted");
            return refused("the session was released");
        }
        described
    }

    /// `far` of a session with a secured side; `None` where it has none, and
    /// the request is the plain one.
    pub(crate) async fn far_secured(&self, far: &Far) -> Option<Result<Answer, Unreachable>> {
        let request = match self.stated(far) {
            Statement::Plain => return None,
            Statement::Unsent(answer) => {
                Counters::bump(&self.counters.refused);
                return Some(Ok(answer));
            }
            Statement::Of(request) => request,
        };
        Some(self.state(far, &self.calling_back(request)).await)
    }

    /// What `far` is asked as, its party remembered as one the relay may
    /// have taken.
    fn stated(&self, far: &Far) -> Statement {
        let is_plain = far.security == FarSecurity::Plain;
        self.sessions(|sessions| match sessions.get_mut(&far.session) {
            None if is_plain => Statement::Plain,
            None => Statement::Unsent(Answer::NotHeld),
            Some(session) if is_plain && !session.is_keyed() => Statement::Plain,
            Some(session) => match statement(session, far) {
                Err(why) => Statement::Unsent(Answer::Refused(why.to_owned())),
                Ok((request, party)) => {
                    session.facing_mut(side_of(far.side)).party = party;
                    Statement::Of(request)
                }
            },
        })
    }

    async fn state(&self, far: &Far, request: &Request) -> Result<Answer, Unreachable> {
        let (name, side) = (far.session.as_str(), side_of(far.side));
        let raw = self.command(name, Slot::Far(side), request).await?;
        let frame = frame::read(&raw).map_err(|e| self.unreadable(e.to_string()))?;
        let outcome = reply::outcome(&frame.body).map_err(|e| self.unreadable(e.to_string()))?;
        if !matches!(outcome, Outcome::Ok { .. }) {
            let answer = self.answered(outcome)?;
            if answer == Answer::NotHeld {
                self.let_go(name);
            }
            return Ok(answer);
        }
        let described =
            secured::described(&frame.body).map_err(|e| self.unreadable(e.to_string()))?;
        let strays = self.sessions(|sessions| {
            let session = sessions.get_mut(name)?;
            let strays = session.facing(side.other()).strays(&described);
            if let Some(party) = &mut session.facing_mut(side).party {
                party.taken = true;
            }
            strays
        });
        match strays {
            None => self.answered(outcome),
            Some(why) => self.deleted(name, why).await,
        }
    }

    /// The session `name`, whose other side the relay describes as `why`,
    /// deleted: not held, or unreachable where the relay does not answer.
    async fn deleted(&self, name: &str, why: &str) -> Result<Answer, Unreachable> {
        if self.counters.miskeyed.fetch_add(1, Ordering::Relaxed) == 0 {
            tracing::error!("rtpengine: a secured session described {why}, deleted");
        }
        match self.release(name).await? {
            Answer::Refused(reason) => Err(Unreachable(reason)),
            _ => Ok(Answer::NotHeld),
        }
    }
}
