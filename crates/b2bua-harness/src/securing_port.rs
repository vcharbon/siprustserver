//! A media port that keys its secured sides and ends no SRTP
//! ([`FakeSecuringPort`]): what a call's descriptions and the relay's
//! commands say of keys is asserted against it, on a relay that knows none.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, FarSecurity,
    GrantedKeys, Open, Probe, RelayKey, Renew, SideSecurity, Unreachable,
};
use srtp::{sdes, MasterKey, Suite};

/// The port `inner` as one of a relay that secures media. Each secured side
/// of an opening is granted a test key for each suite it asks, none given
/// twice, and the same again to the opening repeated. A far address of a side
/// opened otherwise, or whose keys are missing, or whose key of ours was not
/// granted that side under that name, is refused, and never reaches `inner`,
/// which is told every side plain. A side renewed is granted new keys, those it
/// had before no longer its own, and is refused every command that names the
/// session until the renewal ends; one that ends once its session was released
/// opens the session again on `inner`.
pub struct FakeSecuringPort {
    inner: Arc<dyn AnchorPort>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    drawn: u16,
    sessions: BTreeMap<String, Opened>,
    last: String,
    told: Vec<Stated>,
    refused: Vec<String>,
    renewals: Vec<(AnchorSideId, SideSecurity)>,
    answers: Renewals,
}

struct Opened {
    open: Open,
    keys: GrantedKeys,
    secured: [bool; 2],
    renewing: bool,
    released: bool,
}

/// A far address the port took: where, and how its side is secured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stated {
    pub side: AnchorSideId,
    pub rtp: SocketAddr,
    pub security: ToldSecurity,
}

/// How a [`FakeSecuringPort`] answers the renewals asked of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Renewals {
    #[default]
    Granted,
    /// Granted once this long has passed.
    GrantedAfter(Duration),
    Refused,
    Unanswered,
    /// Granted the keys the side has already.
    Repeated,
}

/// How a far address stated its side's security, the keys as a description
/// writes them (`inline:…`). Printed, each key is a digest of itself.
#[derive(Clone, PartialEq, Eq)]
pub enum ToldSecurity {
    Plain,
    /// Secured, and closed.
    Closed,
    Keyed {
        party: String,
        ours: String,
    },
}

impl fmt::Debug for ToldSecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digest = |key: &String| {
            let mut hasher = DefaultHasher::new();
            key.hash(&mut hasher);
            hasher.finish()
        };
        match self {
            Self::Plain => f.write_str("Plain"),
            Self::Closed => f.write_str("Closed"),
            Self::Keyed { party, ours } => {
                write!(f, "Keyed {{ party: {:x}, ours: {:x} }}", digest(party), digest(ours))
            }
        }
    }
}

impl FakeSecuringPort {
    pub fn over(inner: Arc<dyn AnchorPort>) -> Arc<Self> {
        Arc::new(Self { inner, state: Mutex::default() })
    }

    /// The keys granted `side` of the session opened last, in the order of
    /// the suites asked, as a description writes them.
    pub fn granted(&self, side: AnchorSideId) -> Vec<String> {
        let state = self.state();
        let opened = state.sessions.get(&state.last);
        let keys = opened.map(|opened| of_side(&opened.keys, side)).unwrap_or_default();
        keys.iter().map(|granted| params(&granted.key)).collect()
    }

    /// How each far address taken stated `side`, in order.
    pub fn told(&self, side: AnchorSideId) -> Vec<ToldSecurity> {
        let state = self.state();
        let of_side = state.told.iter().filter(|stated| stated.side == side);
        of_side.map(|stated| stated.security.clone()).collect()
    }

    /// Each far address taken, in order.
    pub fn stated(&self) -> Vec<Stated> {
        self.state().told.clone()
    }

    /// Each renewal asked, in order: the side, and how it is secured from
    /// then on.
    pub fn renewals(&self) -> Vec<(AnchorSideId, SideSecurity)> {
        self.state().renewals.clone()
    }

    /// Answer the renewals asked from now on as `answers` states.
    pub fn answer_renewals(&self, answers: Renewals) {
        self.state().answers = answers;
    }

    /// Why each command refused was, in order.
    pub fn refused(&self) -> Vec<String> {
        self.state().refused.clone()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("no holder panics")
    }
}

fn of_side(keys: &GrantedKeys, side: AnchorSideId) -> &[RelayKey] {
    match side {
        AnchorSideId::Caller => &keys.caller,
        AnchorSideId::Callee => &keys.callee,
    }
}

fn index(side: AnchorSideId) -> usize {
    usize::from(side == AnchorSideId::Callee)
}

fn params(key: &MasterKey) -> String {
    sdes::write(key).as_str().to_string()
}

impl State {
    /// A key for each suite of `security`, each unlike any drawn before.
    fn keys(&mut self, security: &SideSecurity) -> Vec<RelayKey> {
        let suites = security.suites().unwrap_or_default().iter();
        let suites = suites.filter_map(|suite| Suite::from_name(suite.name()));
        suites.map(|suite| self.key(suite)).collect()
    }

    fn key(&mut self, suite: Suite) -> RelayKey {
        self.drawn += 1;
        let octets = |len: usize| -> Vec<u8> {
            self.drawn.to_le_bytes().into_iter().cycle().take(len).collect()
        };
        let key = MasterKey::new(suite, &octets(suite.key_len()), &octets(suite.salt_len()));
        RelayKey {
            tag: u32::from(self.drawn) + 100,
            key: Arc::new(key.expect("the suite's lengths")),
        }
    }

    /// How `security` states `side` of `session`; why it may not.
    fn read(
        &self,
        session: &str,
        side: AnchorSideId,
        security: &FarSecurity,
    ) -> Result<ToldSecurity, String> {
        let opened = self.sessions.get(session).ok_or("a session never opened")?;
        if opened.renewing {
            return Err(format!("{side:?} stated while a renewal runs"));
        }
        let secured = opened.secured[index(side)];
        let keys = match (secured, security) {
            (false, FarSecurity::Plain) => return Ok(ToldSecurity::Plain),
            (true, FarSecurity::Secured(None)) => return Ok(ToldSecurity::Closed),
            (true, FarSecurity::Secured(Some(keys))) => keys,
            _ => return Err(format!("{side:?} stated {security:?}, opened otherwise")),
        };
        let (party, ours) = keys.both().ok_or("a key is missing")?;
        let granted = of_side(&opened.keys, side).iter();
        if !granted.clone().any(|g| g.tag == keys.relay_tag && Arc::ptr_eq(&g.key, ours)) {
            return Err(format!("no key {} was granted {side:?}", keys.relay_tag));
        }
        if [party, ours].iter().any(|key| key.suite().name() != keys.suite.name()) {
            return Err("a key of another suite".to_string());
        }
        Ok(ToldSecurity::Keyed { party: params(party), ours: params(ours) })
    }

    /// The keys `renew` grants, the side's own from now on; what of its
    /// session is to be opened again.
    fn renewed(&mut self, renew: &Renew) -> Result<(Vec<RelayKey>, Option<Open>), AnchorRefused> {
        let granted = self.keys(&renew.security);
        let repeats = self.answers == Renewals::Repeated;
        let opened = self.sessions.get_mut(&renew.session);
        let opened = opened.ok_or_else(|| AnchorRefused("a session never opened".to_string()))?;
        opened.renewing = false;
        if repeats {
            return Ok((of_side(&opened.keys, renew.side).to_vec(), None));
        }
        match renew.side {
            AnchorSideId::Caller => opened.keys.caller.clone_from(&granted),
            AnchorSideId::Callee => opened.keys.callee.clone_from(&granted),
        }
        opened.secured[index(renew.side)] = renew.security.suites().is_some();
        let again = std::mem::take(&mut opened.released).then(|| opened.open.clone());
        Ok((granted, again))
    }
}

#[async_trait]
impl AnchorPort for FakeSecuringPort {
    fn pair(&self) -> &str {
        self.inner.pair()
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        let mut plain = open.clone();
        plain.caller.security = SideSecurity::Plain;
        plain.callee.security = SideSecurity::Plain;
        let grant = self.inner.open(&plain).await?;
        let mut state = self.state();
        state.last.clone_from(&open.session);
        if !state.sessions.contains_key(&open.session) {
            let sides = [&open.caller.security, &open.callee.security];
            let [caller, callee] = sides.map(|security| state.keys(security));
            let secured = sides.map(|security| security.suites().is_some());
            let keys = GrantedKeys { caller, callee };
            let opened = Opened { open: plain, keys, secured, renewing: false, released: false };
            state.sessions.insert(open.session.clone(), opened);
        }
        Ok(AnchorGrant { keys: state.sessions[&open.session].keys.clone(), ..grant })
    }

    async fn renew(&self, renew: &Renew) -> Result<Vec<RelayKey>, AnchorRefused> {
        let answers = {
            let mut state = self.state();
            state.renewals.push((renew.side, renew.security.clone()));
            if let Some(opened) = state.sessions.get_mut(&renew.session) {
                opened.renewing = true;
            }
            state.answers
        };
        match answers {
            Renewals::Granted | Renewals::Repeated => {}
            Renewals::GrantedAfter(late) => tokio::time::sleep(late).await,
            Renewals::Refused => {
                if let Some(opened) = self.state().sessions.get_mut(&renew.session) {
                    opened.renewing = false;
                }
                return Err(AnchorRefused("no key is renewed".to_string()));
            }
            Renewals::Unanswered => std::future::pending().await,
        }
        let (keys, again) = self.state().renewed(renew)?;
        if let Some(open) = again {
            self.inner.open(&open).await?;
        }
        Ok(keys)
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        if let AnchorCommand::Release(release) = command {
            if let Some(opened) = self.state().sessions.get_mut(&release.session) {
                opened.released = true;
            }
        }
        let AnchorCommand::Far(far) = command else { return self.inner.send(command).await };
        {
            let mut state = self.state();
            match state.read(&far.session, far.side, &far.security) {
                Ok(security) => {
                    state.told.push(Stated { side: far.side, rtp: far.rtp, security });
                }
                Err(why) => {
                    state.refused.push(why.clone());
                    return Ok(Answer::Refused(why));
                }
            }
        }
        let plain = far.clone().with_security(FarSecurity::Plain);
        self.inner.send(&AnchorCommand::Far(plain)).await
    }

    fn release_given_up(&self, session: &str) {
        self.inner.release_given_up(session);
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        self.inner.list().await
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        self.inner.probe().await
    }

    fn learns_sources(&self) -> bool {
        self.inner.learns_sources()
    }

    fn secures_media(&self) -> bool {
        true
    }
}
