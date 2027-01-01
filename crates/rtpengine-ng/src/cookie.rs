//! Cookies and the retry table. A cookie is an instance tag, a boot nonce
//! and a counter: two instances, or one instance booted twice, never mint
//! the same cookie, and one instance never mints a cookie twice. The relay
//! answers a cookie it saw from a cache without applying the request, so a
//! cookie is reused only for a retry of an equal request.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::request::Side;

/// The longest instance tag a cookie carries; a longer one is cut.
pub const MAX_TAG: usize = 16;

/// A cookie minted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cookie(String);

impl Cookie {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The cookies of one instance.
#[derive(Debug, Clone)]
pub struct CookieMint {
    prefix: String,
    counter: u64,
}

/// Whether a cookie carries `tag` whole: 1 to [`MAX_TAG`] ASCII letters,
/// digits, `-` and `_`.
pub fn is_tag(tag: &str) -> bool {
    (1..=MAX_TAG).contains(&tag.len())
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl CookieMint {
    /// The mint of the instance `tag`, booted with `nonce`. The tag keeps
    /// its first [`MAX_TAG`] ASCII letters, digits, `-` and `_`: two tags
    /// [`is_tag`] refuses may mint the same cookies.
    pub fn new(tag: &str, nonce: u64) -> Self {
        let tag: String = tag
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(MAX_TAG)
            .collect();
        Self { prefix: format!("{tag}.{nonce:x}."), counter: 0 }
    }

    /// A cookie this mint never gave before.
    pub fn mint(&mut self) -> Cookie {
        self.counter = self.counter.wrapping_add(1);
        Cookie(format!("{}{:x}", self.prefix, self.counter))
    }
}

/// What a session's command is about: one entry each in the retry table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Slot {
    Far(Side),
    Release,
}

/// A command's entry: the body its cookie was minted for, the cookie, and
/// its age, the time it was minted at and its rank among the mints. The body
/// may hold a key: it is wiped on drop, and its `Debug` gives its length.
#[derive(Clone)]
struct Entry {
    body: Zeroizing<Vec<u8>>,
    cookie: Cookie,
    age: (Duration, u64),
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut entry = f.debug_struct("Entry");
        entry.field("bytes", &self.body.len()).field("cookie", &self.cookie);
        entry.field("age", &self.age).finish()
    }
}

/// The key of an entry: a session's name and slot.
type Key = (String, Slot);

/// The cookie of each command not yet settled, by session and slot, with
/// the body it was minted for. A request equal to its slot's entry within
/// the entry's lifetime is a retry and gets its cookie again; any other is
/// minted a new one, which replaces the entry. An entry lives its lifetime
/// from its mint, a retry renewing nothing, as the relay's cache keeps a
/// cookie's reply a fixed time from its first request; a request after it is
/// minted a new cookie, so the relay applies it again. At most `max` entries
/// are kept: past it, the oldest minted is let go.
#[derive(Debug, Clone)]
pub struct RetryTable {
    entries: BTreeMap<Key, Entry>,
    by_age: BTreeMap<(Duration, u64), Key>,
    minted: u64,
    max: usize,
    lifetime: Duration,
}

impl RetryTable {
    /// An empty table of at most `max` entries, at least one, each living
    /// `lifetime`.
    pub fn new(max: usize, lifetime: Duration) -> Self {
        Self {
            entries: BTreeMap::new(),
            by_age: BTreeMap::new(),
            minted: 0,
            max: max.max(1),
            lifetime,
        }
    }

    /// The cookie of `body`, sent on `session`'s `slot` at `now`, the time
    /// since an origin the caller keeps for the table's life: its entry's
    /// when the entry holds an equal body and lives, else one `mint` gives,
    /// then held.
    pub fn cookie(
        &mut self,
        session: &str,
        slot: Slot,
        body: &[u8],
        now: Duration,
        mint: &mut CookieMint,
    ) -> Cookie {
        self.expire(now);
        let key = (session.to_owned(), slot);
        if let Some(entry) = self.entries.get(&key) {
            if entry.body.as_slice() == body {
                return entry.cookie.clone();
            }
        }
        self.remove(&key);
        if self.entries.len() >= self.max {
            if let Some((_, oldest)) = self.by_age.pop_first() {
                self.entries.remove(&oldest);
            }
        }
        let cookie = mint.mint();
        self.minted = self.minted.wrapping_add(1);
        let age = (now, self.minted);
        self.by_age.insert(age, key.clone());
        self.entries.insert(key, Entry { body: body.to_vec().into(), cookie: cookie.clone(), age });
        cookie
    }

    /// The command of `session`'s `slot` under `cookie` is settled: its
    /// entry goes, unless a later command replaced it.
    pub fn settle(&mut self, session: &str, slot: Slot, cookie: &Cookie) {
        let key = (session.to_owned(), slot);
        if self.entries.get(&key).is_some_and(|entry| entry.cookie == *cookie) {
            self.remove(&key);
        }
    }

    /// Every entry of `session` goes: the relay set the session's sides
    /// back, or let it go, so an equal command after it is a new one.
    pub fn forget(&mut self, session: &str) {
        for slot in [Slot::Far(Side::Caller), Slot::Far(Side::Callee), Slot::Release] {
            self.remove(&(session.to_owned(), slot));
        }
    }

    fn remove(&mut self, key: &Key) {
        if let Some(entry) = self.entries.remove(key) {
            self.by_age.remove(&entry.age);
        }
    }

    /// The entries minted `lifetime` or longer before `now` go.
    fn expire(&mut self, now: Duration) {
        for _ in 0..self.by_age.len() {
            let Some(((minted, _), _)) = self.by_age.first_key_value() else {
                return;
            };
            if now.saturating_sub(*minted) < self.lifetime {
                return;
            }
            if let Some((_, key)) = self.by_age.pop_first() {
                self.entries.remove(&key);
            }
        }
    }

    /// The entries held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
