//! A media port that keys its secured sides and ends no SRTP
//! ([`FakeSecuringPort`]): what a call's descriptions and the relay's
//! commands say of keys is asserted against it, on a relay that knows none.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, FarSecurity,
    GrantedKeys, Open, Probe, RelayKey, SideSecurity, Unreachable,
};
use srtp::{sdes, MasterKey, Suite};

/// The port `inner` as one of a relay that secures media. Each secured side
/// of an opening is granted a test key for each suite it asks, none given
/// twice, and the same again to the opening repeated. A far address of a side
/// opened otherwise, or whose keys are missing, or whose key of ours was not
/// granted that side under that name, is refused, and never reaches `inner`,
/// which is told every side plain.
pub struct FakeSecuringPort {
    inner: Arc<dyn AnchorPort>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    drawn: u8,
    sessions: BTreeMap<String, Opened>,
    last: String,
    told: Vec<(AnchorSideId, ToldSecurity)>,
    refused: Vec<String>,
}

struct Opened {
    keys: GrantedKeys,
    secured: [bool; 2],
}

/// How a far address stated its side's security, the keys as a description
/// writes them (`inline:…`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToldSecurity {
    Plain,
    /// Secured, and closed.
    Closed,
    Keyed {
        party: String,
        ours: String,
    },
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
        state.told.iter().filter(|(of, _)| *of == side).map(|(_, told)| told.clone()).collect()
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
        let octets = |len: usize| vec![self.drawn; len];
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
        let secured = opened.secured[usize::from(side == AnchorSideId::Callee)];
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
            let opened = Opened { keys: GrantedKeys { caller, callee }, secured };
            state.sessions.insert(open.session.clone(), opened);
        }
        Ok(AnchorGrant { keys: state.sessions[&open.session].keys.clone(), ..grant })
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        let AnchorCommand::Far(far) = command else { return self.inner.send(command).await };
        {
            let mut state = self.state();
            match state.read(&far.session, far.side, &far.security) {
                Ok(told) => state.told.push((far.side, told)),
                Err(why) => {
                    state.refused.push(why.clone());
                    return Ok(Answer::Refused(why));
                }
            }
        }
        let plain = far.clone().with_security(FarSecurity::Plain);
        self.inner.send(&AnchorCommand::Far(plain)).await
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
