//! Cookies and the retry table. A cookie is an instance tag, a boot nonce
//! and a counter: two instances, or one instance booted twice, never mint
//! the same cookie, and one instance never mints a cookie twice. The relay
//! answers a cookie it saw from a cache without applying the request, so a
//! cookie is reused only for a retry of an equal request.

use std::collections::BTreeMap;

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

/// The cookie of each command not yet settled, by session and slot, with
/// the body it was minted for. A request equal to its slot's entry is a
/// retry and gets its cookie again; any other is minted a new one, which
/// replaces the entry. At most `max` entries are kept: past it, the oldest
/// by session name is let go, and a retry of it is minted a new cookie, so
/// the relay applies it again.
#[derive(Debug, Clone)]
pub struct RetryTable {
    entries: BTreeMap<(String, Slot), (Vec<u8>, Cookie)>,
    max: usize,
}

impl RetryTable {
    /// An empty table of at most `max` entries, at least one.
    pub fn new(max: usize) -> Self {
        Self { entries: BTreeMap::new(), max: max.max(1) }
    }

    /// The cookie of `body`, sent on `session`'s `slot`: its entry's when
    /// the entry holds an equal body, else one `mint` gives, then held.
    pub fn cookie(
        &mut self,
        session: &str,
        slot: Slot,
        body: &[u8],
        mint: &mut CookieMint,
    ) -> Cookie {
        let key = (session.to_owned(), slot);
        if let Some((held, cookie)) = self.entries.get(&key) {
            if held.as_slice() == body {
                return cookie.clone();
            }
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max {
            self.entries.pop_first();
        }
        let cookie = mint.mint();
        self.entries.insert(key, (body.to_vec(), cookie.clone()));
        cookie
    }

    /// The command of `session`'s `slot` under `cookie` is settled: its
    /// entry goes, unless a later command replaced it.
    pub fn settle(&mut self, session: &str, slot: Slot, cookie: &Cookie) {
        let key = (session.to_owned(), slot);
        if self.entries.get(&key).is_some_and(|(_, held)| held == cookie) {
            self.entries.remove(&key);
        }
    }

    /// Every entry of `session` goes: an opening or a release of it was
    /// applied, after which an equal command is a new one.
    pub fn forget(&mut self, session: &str) {
        for slot in [Slot::Far(Side::Caller), Slot::Far(Side::Callee), Slot::Release] {
            self.entries.remove(&(session.to_owned(), slot));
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
