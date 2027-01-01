//! The SRTP keys of a worker's calls ([`Keys`]), on a worker whose relay
//! secures media: every key a message received states is sealed as the
//! message reaches the router ([`Keys::seal`]) and held here alone, by its
//! handle, so no call's record, trace or turn sees one (ADR-0095). A sealed
//! message is opened as it leaves ([`Keys::opened`]), and only for a key of
//! this worker's own, granted for the side it leaves on.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use b2bua_core::anchor::handles_in_effect;
use call::{Call, CallBodyCodec, CallModelState, MsgpackCodec};
use observe::WaveSet;
use sip_ids::SigningKey;
use sip_message::head_keys::{head_states_key, without_head_keys};
use sip_message::rebodied::{body_of, rebodied};
use sip_message::sdp_sealed::{open_keys, seal_keys, KeyHandle, KeyMayNotLeave, RefusedKey};
use sip_message::{read_stored, Bytes, SipMessage};
use sip_txn::IdGen;
use srtp::sdes::{self, KeyParams, SdesError};
use srtp::{MasterKey, Suite};

use super::{
    session_name, session_owed, AnchorSideId, Far, FarSecurity, OurKey, RelayKey, SrtpSuite,
};

/// The keys taken of one message; the lines past them are refused.
const KEYS_A_MESSAGE: usize = 16;

/// The parties' keys one session holds: past it the oldest go, but those in
/// effect ([`handles_in_effect`]), which are few.
const KEYS_A_SESSION: usize = 64;

/// What the master key and salt, and what is stated beside them, are hashed
/// under, apart.
const KEY: &[u8] = b"key";
const STATED: &[u8] = b"stated";

/// The keys a message received states, by handle, until its turn's commit
/// takes them ([`Keys::settle`]).
#[derive(Debug, Default)]
pub(crate) struct StatedKeys(Vec<(KeyHandle, Arc<MasterKey>)>);

/// A message received that cannot be sealed: it goes no further.
#[derive(Debug)]
pub(crate) struct Unsealable;

/// The side of a relay session a message leaves on.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Facing<'a> {
    pub(crate) session: &'a str,
    pub(crate) side: AnchorSideId,
}

/// A worker's table of keys, in memory alone, and the secret its handles are
/// hashed under, drawn at its start.
pub(crate) struct Keys {
    secret: SigningKey,
    table: Mutex<Table>,
    stopped: AtomicU64,
    held_back: Arc<WaveSet<String>>,
}

#[derive(Default)]
struct Table {
    /// The keys of each session, by its name.
    sessions: HashMap<String, Vec<Held>>,
    /// The keys the message of a call's turn in progress states, by call.
    turns: HashMap<String, Arc<StatedKeys>>,
}

struct Held {
    handle: KeyHandle,
    key: Arc<MasterKey>,
    /// The side the relay granted the key for; `None`: a party's own.
    ours_for: Option<AnchorSideId>,
    /// A record of the call named the key.
    landed: bool,
}

impl Keys {
    /// An empty table, its secret drawn from the operating system: no seed a
    /// host states gives it. A worker that can draw none does not start.
    #[expect(clippy::expect_used, reason = "a guessable secret would let a peer write a handle")]
    pub(crate) fn at_random() -> Self {
        Self::drawn(&IdGen::from_entropy().expect("the operating system's random source answers"))
    }

    /// An empty table, its secret 32 bytes of four tags drawn from `id_gen`.
    fn drawn(id_gen: &IdGen) -> Self {
        let mut secret = [0u8; 32];
        let drawn = (0..4).flat_map(|_| id_gen.new_tag().into_bytes());
        for (slot, byte) in secret.iter_mut().zip(drawn) {
            *slot = byte;
        }
        #[expect(clippy::expect_used, reason = "32 bytes is inside SigningKey's key range")]
        let secret = SigningKey::new(&secret).expect("a 32-byte key");
        Self {
            secret,
            table: Mutex::default(),
            stopped: AtomicU64::new(0),
            held_back: crate::lifecycle::key_waves(),
        }
    }

    /// The handle of `key`.
    pub(crate) fn handle(&self, key: &MasterKey) -> KeyHandle {
        let params = sdes::write(key);
        let text = params.as_str();
        let (keying, stated) = text.split_once('|').unwrap_or((text, ""));
        let [a, b, c, d, ..] = self.secret.sign(&[STATED, stated.as_bytes()]);
        KeyHandle::new(self.secret.sign(&[KEY, keying.as_bytes()]), [a, b, c, d])
    }

    /// Seal `message`, received as `datagram`: every key its body states is
    /// replaced by its handle, or by why it is refused, and one its head
    /// states is blotted out. What `datagram` holds past the message, sealed
    /// nowhere, is cut from it. The keys taken, none for a message whose body
    /// states none.
    pub(crate) fn seal(
        &self,
        message: &mut Box<SipMessage>,
        datagram: &mut Bytes,
    ) -> Result<Option<Arc<StatedKeys>>, Unsealable> {
        if let Some(image) = without_head_keys(message.image()) {
            **message = read_stored(&image).map_err(|_| Unsealable)?;
            *datagram = without_head_keys(datagram).unwrap_or(image).into();
        }
        cut_past(message.body(), datagram);
        let mut stated = StatedKeys::default();
        let sealed = seal_keys(message.body(), |suite, params| {
            if stated.0.len() >= KEYS_A_MESSAGE {
                return Err(RefusedKey::TooMany);
            }
            let suite = Suite::from_name(suite).ok_or(RefusedKey::Suite)?;
            let key = sdes::read(suite, params).map_err(refused)?.key;
            let handle = self.handle(&key);
            stated.0.push((handle, Arc::new(key)));
            Ok((suite.name(), handle))
        });
        let Some(body) = sealed else { return Ok(None) };
        let image = rebodied(message.image(), &body).ok_or(Unsealable)?;
        **message = read_stored(&image).map_err(|_| Unsealable)?;
        *datagram = rebodied(datagram, &body).unwrap_or(image).into();
        Ok(Some(Arc::new(stated)))
    }

    /// Hold `stated`, what the message of `call_ref`'s turn states, for that
    /// turn's commits, until the answer is dropped with the turn.
    pub(crate) fn heard(self: &Arc<Self>, call_ref: &str, stated: Arc<StatedKeys>) -> Heard {
        self.table().turns.insert(call_ref.to_string(), stated);
        Heard { keys: self.clone(), call_ref: call_ref.to_string() }
    }

    /// Hold, of the parties' keys of `call`, which a turn just landed, those
    /// its record names anywhere in it, the ones that turn's message states among
    /// them; and of the relay's, those it names or no record named yet, so a
    /// renewed side's old keys go once nothing it holds states them. Past
    /// [`KEYS_A_SESSION`] of the parties' it leaves out the oldest no side is
    /// spoken to under. A
    /// call that owes no session holds none, and one that ended no new one.
    pub(crate) fn settle(&self, call: &Call) {
        if !session_owed(call) || call.state == CallModelState::Terminated {
            return;
        }
        let mut table = self.table();
        let Table { sessions, turns } = &mut *table;
        let stated = turns.get(&call.call_ref);
        let session = session_name(call);
        if stated.is_none() && !sessions.contains_key(session) {
            return;
        }
        let Ok(record) = MsgpackCodec::new().encode(call) else { return };
        let named: HashSet<KeyHandle> = KeyHandle::named_in(&record).into_iter().collect();
        let held = sessions.entry(session.to_string()).or_default();
        for (handle, key) in stated.iter().flat_map(|stated| &stated.0) {
            if held.iter().all(|held| held.handle != *handle) {
                held.push(Held { handle: *handle, key: key.clone(), ours_for: None, landed: true });
            }
        }
        held.retain_mut(|held| {
            let named = named.contains(&held.handle);
            let kept = named || (held.ours_for.is_some() && !held.landed);
            held.landed |= named;
            kept
        });
        bound(held, call);
        if held.is_empty() {
            sessions.remove(session);
        }
    }

    /// Hold `key` as the relay's grant for `side` of the session `session`,
    /// once however often it is granted; its handle.
    pub(crate) fn grant(
        &self,
        session: &str,
        side: AnchorSideId,
        key: &Arc<MasterKey>,
    ) -> KeyHandle {
        let handle = self.handle(key);
        let mut table = self.table();
        let held = table.sessions.entry(session.to_string()).or_default();
        if held.iter().all(|held| held.handle != handle || held.ours_for != Some(side)) {
            held.push(Held { handle, key: key.clone(), ours_for: Some(side), landed: false });
        }
        handle
    }

    /// `keys`, granted `side` of `session` for `suites`, held ([`grant`](Self::grant)),
    /// as the call names them.
    pub(crate) fn grant_all(
        &self,
        session: &str,
        side: AnchorSideId,
        suites: &[SrtpSuite],
        keys: &[RelayKey],
    ) -> Vec<OurKey> {
        let suites = suites.iter().zip(keys);
        let ours = suites.map(|(suite, granted)| OurKey {
            suite: *suite,
            handle: self.grant(session, side, &granted.key),
            relay_tag: granted.tag,
        });
        ours.collect()
    }

    /// Whether the session `session` holds `key`, granted or a party's.
    pub(crate) fn holds(&self, session: &str, key: &MasterKey) -> bool {
        let handle = self.handle(key);
        let table = self.table();
        table.sessions.get(session).is_some_and(|held| held.iter().any(|h| h.handle == handle))
    }

    /// The keys of `far`, a far address of a secured side, beside their
    /// handles; one this worker does not hold is left out, and the relay
    /// refuses the command.
    pub(crate) fn put_in(&self, far: &mut Far) {
        let FarSecurity::Secured(Some(keys)) = &mut far.security else { return };
        let table = self.table();
        let Some(held) = table.sessions.get(&far.session) else { return };
        let key_of = |handle: KeyHandle, ours_for: Option<AnchorSideId>| {
            let of = held.iter().find(|h| h.handle == handle && h.ours_for == ours_for)?;
            Some(of.key.clone())
        };
        keys.party.key = key_of(keys.party.handle, None);
        keys.ours.key = key_of(keys.ours.handle, Some(far.side));
    }

    /// Forget every key of the session `session`, released.
    pub(crate) fn forget(&self, session: &str) {
        self.table().sessions.remove(session);
    }

    /// Forget every key: the worker stopped.
    pub(crate) fn clear(&self) {
        *self.table() = Table::default();
    }

    /// `image`, a message leaving `facing` a side, with its keys in the place
    /// of their handles, its length restated; `None` where it states none.
    /// Refused where it states a key that is not one of this worker's own,
    /// granted for that side: any at all where it faces none, or in its head.
    pub(crate) fn opened(
        &self,
        image: &[u8],
        facing: Option<Facing<'_>>,
    ) -> Result<Option<Vec<u8>>, KeyMayNotLeave> {
        if head_states_key(image) {
            return Err(KeyMayNotLeave);
        }
        let Some(body) = body_of(image) else { return Ok(None) };
        let params = |suite: &str, handle: &KeyHandle| self.own_params(suite, handle, facing?);
        match open_keys(body, params)? {
            Some(body) => rebodied(image, &body).map(Some).ok_or(KeyMayNotLeave),
            None => Ok(None),
        }
    }

    fn own_params(&self, suite: &str, handle: &KeyHandle, facing: Facing<'_>) -> Option<KeyParams> {
        let table = self.table();
        let held = table.sessions.get(facing.session)?.iter().find(|held| {
            held.handle == *handle
                && held.ours_for == Some(facing.side)
                && held.key.suite().name() == suite
        })?;
        Some(sdes::write(&held.key))
    }

    /// Count, and log in its episode, a message stopped as it was about to
    /// leave on a leg of the call `call_ref`, or on none.
    pub(crate) fn stop(&self, call_ref: Option<&str>) {
        self.stopped.fetch_add(1, Ordering::Relaxed);
        let place = if call_ref.is_some() { "leg" } else { "no-leg" };
        self.held_back.record_with(place, "stopped", 1, call_ref.unwrap_or("-").to_string());
    }

    /// Log in its episode a message dropped as it arrived ([`Unsealable`]).
    pub(crate) fn unsealable(&self) {
        self.held_back.record_with("arrival", "dropped", 1, "-".to_string());
    }

    /// The messages stopped so far.
    pub(crate) fn stopped(&self) -> u64 {
        self.stopped.load(Ordering::Relaxed)
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        crate::poison::locked(&self.table, crate::poison::ANCHOR_KEYS)
    }
}

/// `held`, the keys of `call`'s session, with [`KEYS_A_SESSION`] of the
/// parties' at most, those in effect aside.
fn bound(held: &mut Vec<Held>, call: &Call) {
    let parties = held.iter().filter(|held| held.ours_for.is_none()).count();
    let mut over = parties.saturating_sub(KEYS_A_SESSION);
    if over == 0 {
        return;
    }
    let in_effect = handles_in_effect(call);
    held.retain(|held| {
        let goes = over > 0 && held.ours_for.is_none() && !in_effect.contains(&held.handle);
        over = over.saturating_sub(usize::from(goes));
        !goes
    });
}

/// `datagram`, which a message of `body` was read from, without the octets
/// past that body.
fn cut_past(body: &[u8], datagram: &mut Bytes) {
    let follows = body_of(datagram).map_or(0, <[u8]>::len);
    let past = follows.saturating_sub(body.len());
    datagram.truncate(datagram.len().saturating_sub(past));
}

/// Why a key whose parameters read as `error` is refused.
fn refused(error: SdesError) -> RefusedKey {
    match error {
        SdesError::Malformed | SdesError::KeyMethod | SdesError::SeveralKeys => RefusedKey::Form,
        SdesError::Base64 | SdesError::KeyLength | SdesError::Lifetime | SdesError::Mki => {
            RefusedKey::Key
        }
        SdesError::Kdr
        | SdesError::UnencryptedSrtp
        | SdesError::UnencryptedSrtcp
        | SdesError::UnauthenticatedSrtp
        | SdesError::FecOrder
        | SdesError::FecKey
        | SdesError::WindowSizeHint
        | SdesError::UnknownParameter => RefusedKey::SessionParameter,
    }
}

/// The keys of a turn's message, held for its commits until dropped.
pub(crate) struct Heard {
    keys: Arc<Keys>,
    call_ref: String,
}

impl Drop for Heard {
    fn drop(&mut self) {
        self.keys.table().turns.remove(&self.call_ref);
    }
}

#[cfg(test)]
impl Keys {
    /// How many keys the table holds, those of turns in progress included.
    pub(crate) fn held(&self) -> usize {
        let table = self.table();
        table.sessions.values().map(Vec::len).sum::<usize>()
            + table.turns.values().map(|stated| stated.0.len()).sum::<usize>()
    }
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
