//! The keys of a message sealed: each `a=crypto` line (RFC 4568 §4) of its
//! body carries, in place of its key parameters, a handle that names the key
//! ([`KeyHandle`]) or why the key is refused ([`RefusedKey`]). [`seal_keys`]
//! seals the body of a message received, [`open_keys`] puts the parameters
//! of the keys that may leave back into one to be sent, and
//! [`without_keys`] leaves the lines out. Text alone: who seals reads the
//! key, and holds it.
//!
//! All three read every line of the whole body, whatever its type and its
//! parts, a CR and an LF each ending one, so no part a description reader
//! passes over keeps a key. A key stated outside an `a=crypto` line (`k=`, a
//! capability of RFC 5939, a `key-mgmt` of RFC 4567) is left out with its
//! line, and in a message to be sent refuses it.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::whitespace::trim_bytes;

/// What names a key with none of it: a keyed hash of the key and its salt,
/// then one of what is stated beside them, the lifetime and the MKI. The
/// same parameters always have the same handle.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct KeyHandle {
    key: [u8; 16],
    stated: [u8; 4],
}

/// Text that is no [`KeyHandle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoHandle;

impl fmt::Display for NoHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not the handle of a key")
    }
}

impl std::error::Error for NoHandle {}

/// Why a key a peer stated is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefusedKey {
    /// The line is not a tag, a suite and one `inline` key of RFC 4568 §9.1.
    Form,
    /// The crypto suite is not served.
    Suite,
    /// The key is no base64, or not of its suite's length.
    Key,
    /// A session parameter that is not served (RFC 4568 §6.3).
    SessionParameter,
    /// The message states more keys than are taken of one.
    TooMany,
    /// Another line of its stream has its tag (RFC 4568 §4.1).
    TagRepeated,
}

/// An `a=crypto` line, its key sealed. `Display` writes the whole line,
/// `a=crypto:<tag> <suite> sealed:<handle>` or `… refused:<why>`, without
/// its line ending.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoLine {
    /// The tag as its author wrote it, 1 to 9 digits (RFC 4568 §9.1).
    pub tag: String,
    pub suite: String,
    pub key: Result<KeyHandle, RefusedKey>,
}

/// A message to be sent states a key that may not leave on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyMayNotLeave;

impl fmt::Display for KeyMayNotLeave {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the message states a key that may not leave on it")
    }
}

impl std::error::Error for KeyMayNotLeave {}

const SEALED: &str = "sealed:";
const REFUSED: &str = "refused:";

/// What stands for the tag of a line that has none.
const NO_TAG: &str = "0";
/// What stands for a suite no registry names: a peer can write anything there.
const UNKNOWN_SUITE: &str = "unknown";

/// The suites a refused line names (the SDP Security Descriptions registry).
const REGISTERED_SUITES: [&str; 12] = [
    "AES_CM_128_HMAC_SHA1_80",
    "AES_CM_128_HMAC_SHA1_32",
    "F8_128_HMAC_SHA1_80",
    "SEED_CTR_128_HMAC_SHA1_80",
    "SEED_128_CCM_80",
    "SEED_128_GCM_96",
    "AES_192_CM_HMAC_SHA1_80",
    "AES_192_CM_HMAC_SHA1_32",
    "AES_256_CM_HMAC_SHA1_80",
    "AES_256_CM_HMAC_SHA1_32",
    "AEAD_AES_128_GCM",
    "AEAD_AES_256_GCM",
];

/// The name of a key no message is to state any more: it compares with the key
/// of a handle, and is none itself, so nothing that looks for handles
/// ([`KeyHandle::named_in`]) finds it. Written as 32 hexadecimal digits.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct KeyName([u8; 16]);

impl fmt::Display for KeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for KeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyName({self})")
    }
}

impl TryFrom<String> for KeyName {
    type Error = NoHandle;

    fn try_from(text: String) -> Result<Self, NoHandle> {
        octets(&text).map(Self)
    }
}

impl From<KeyName> for String {
    fn from(name: KeyName) -> Self {
        name.to_string()
    }
}

impl KeyHandle {
    /// The handle of the key whose keyed hash is `key`, stated with what
    /// `stated` is one of.
    pub fn new(key: [u8; 16], stated: [u8; 4]) -> Self {
        Self { key, stated }
    }

    /// Whether `other` names the same key and salt, whatever lifetime and MKI
    /// are stated beside them.
    pub fn is_same_key(&self, other: &Self) -> bool {
        self.key == other.key
    }

    /// The name of its key and salt, without what is stated beside them.
    pub fn name(&self) -> KeyName {
        KeyName(self.key)
    }

    /// The handles written in `bytes`, a message, a body or a record that
    /// holds them among bytes of its own, in order.
    pub fn named_in(bytes: &[u8]) -> Vec<Self> {
        let written = bytes.windows(Self::WRITTEN).filter(|at| at.get(32) == Some(&b'.'));
        written.filter_map(|at| std::str::from_utf8(at).ok()?.parse().ok()).collect()
    }

    /// The length of a handle as it is written.
    const WRITTEN: usize = 41;
}

impl fmt::Display for KeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.", self.name())?;
        self.stated.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for KeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyHandle({self})")
    }
}

impl FromStr for KeyHandle {
    type Err = NoHandle;

    fn from_str(text: &str) -> Result<Self, NoHandle> {
        let (key, stated) = text.split_once('.').ok_or(NoHandle)?;
        Ok(Self { key: octets(key)?, stated: octets(stated)? })
    }
}

impl TryFrom<String> for KeyHandle {
    type Error = NoHandle;

    fn try_from(text: String) -> Result<Self, NoHandle> {
        text.parse()
    }
}

impl From<KeyHandle> for String {
    fn from(handle: KeyHandle) -> Self {
        handle.to_string()
    }
}

/// The `N` octets `text` is in lower-case hexadecimal.
fn octets<const N: usize>(text: &str) -> Result<[u8; N], NoHandle> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Ok(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Ok(byte.wrapping_sub(b'a').wrapping_add(10)),
        _ => Err(NoHandle),
    };
    let mut octets = [0; N];
    if text.len() != N.saturating_mul(2) {
        return Err(NoHandle);
    }
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (octet, [high, low]) in octets.iter_mut().zip(pairs) {
        *octet = (digit(*high)? << 4) | digit(*low)?;
    }
    Ok(octets)
}

impl RefusedKey {
    const ALL: [Self; 6] = [
        Self::Form,
        Self::Suite,
        Self::Key,
        Self::SessionParameter,
        Self::TooMany,
        Self::TagRepeated,
    ];

    fn word(self) -> &'static str {
        match self {
            Self::Form => "form",
            Self::Suite => "suite",
            Self::Key => "key",
            Self::SessionParameter => "session-parameter",
            Self::TooMany => "too-many",
            Self::TagRepeated => "tag-repeated",
        }
    }
}

impl CryptoLine {
    /// The sealed line whose value, what follows `a=crypto:`, is `value`;
    /// `None` where it is not one [`seal_keys`] writes.
    pub fn read(value: &str) -> Option<Self> {
        let mut fields = crate::whitespace::split(value);
        let (tag, suite, params) = (fields.next()?, fields.next()?, fields.next()?);
        if fields.next().is_some() || !is_tag(tag) {
            return None;
        }
        let key = match params.strip_prefix(SEALED) {
            Some(handle) => Ok(handle.parse().ok()?),
            None => {
                let word = params.strip_prefix(REFUSED)?;
                Err(RefusedKey::ALL.into_iter().find(|why| why.word() == word)?)
            }
        };
        Some(Self { tag: tag.to_string(), suite: suite.to_string(), key })
    }
}

impl fmt::Display for CryptoLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a=crypto:{} {} ", self.tag, self.suite)?;
        match &self.key {
            Ok(handle) => write!(f, "{SEALED}{handle}"),
            Err(why) => write!(f, "{REFUSED}{}", why.word()),
        }
    }
}

/// `body`, received, with each of its keys sealed; `None` where it states
/// none. `seal` is given a line's suite and its key parameters (RFC 4568
/// §9.1, session parameters included), and answers the suite as it is
/// registered with the key's handle. Of a refused line its tag and a
/// registered suite stay, and nothing else its author wrote; a line that
/// arrives sealed is refused as any other off its form.
pub fn seal_keys(
    body: &[u8],
    mut seal: impl FnMut(&str, &str) -> Result<(&'static str, KeyHandle), RefusedKey>,
) -> Option<Vec<u8>> {
    let sealed = rewritten(body, |line| match line {
        Line::Crypto(value) => Ok(Written::As(sealed_line(value, &mut seal).to_string())),
        Line::Secret => Ok(Written::Left),
        Line::Other => Ok(Written::AsIs),
    });
    let Ok::<_, std::convert::Infallible>(sealed) = sealed;
    sealed
}

/// `body`, to be sent, with the key parameters `params` gives for a sealed
/// line's suite and handle in place of the handle; `None` where it states no
/// key. Refused where `params` gives none, and where the body states a key
/// any other way: a refused line, a line that is not sealed.
pub fn open_keys<P: AsRef<str>>(
    body: &[u8],
    mut params: impl FnMut(&str, &KeyHandle) -> Option<P>,
) -> Result<Option<Vec<u8>>, KeyMayNotLeave> {
    rewritten(body, |line| match line {
        Line::Crypto(value) => {
            let CryptoLine { tag, suite, key } = CryptoLine::read(value).ok_or(KeyMayNotLeave)?;
            let handle = key.map_err(|_| KeyMayNotLeave)?;
            let params = params(&suite, &handle).ok_or(KeyMayNotLeave)?;
            Ok(Written::As(format!("a=crypto:{tag} {suite} {}", params.as_ref())))
        }
        Line::Secret => Err(KeyMayNotLeave),
        Line::Other => Ok(Written::AsIs),
    })
}

/// `body` without the lines that state a key, sealed or not; `None` where it
/// has none.
pub fn without_keys(body: &[u8]) -> Option<Vec<u8>> {
    let left = rewritten(body, |line| match line {
        Line::Crypto(_) | Line::Secret => Ok(Written::Left),
        Line::Other => Ok(Written::AsIs),
    });
    let Ok::<_, std::convert::Infallible>(left) = left;
    left
}

fn sealed_line(
    value: &str,
    seal: &mut impl FnMut(&str, &str) -> Result<(&'static str, KeyHandle), RefusedKey>,
) -> CryptoLine {
    let (tag, rest) = field(value);
    let (suite, params) = field(rest);
    let key = if is_tag(tag) { seal(suite, params) } else { Err(RefusedKey::Form) };
    let tag = if is_tag(tag) { tag } else { NO_TAG };
    let registered = REGISTERED_SUITES.into_iter().find(|name| name.eq_ignore_ascii_case(suite));
    let (suite, key) = match key {
        Ok((suite, handle)) => (suite, Ok(handle)),
        Err(why) => (registered.unwrap_or(UNKNOWN_SUITE), Err(why)),
    };
    CryptoLine { tag: tag.to_string(), suite: suite.to_string(), key }
}

/// The first field of `text`, and what follows it.
fn field(text: &str) -> (&str, &str) {
    let text = crate::whitespace::trim_start(text);
    text.split_once([' ', '\t']).unwrap_or((text, ""))
}

fn is_tag(text: &str) -> bool {
    (1..=9).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// A line of a body, by what it states of a key.
enum Line<'a> {
    /// An `a=crypto` line, however spaced and cased: its value, empty where
    /// it is no UTF-8.
    Crypto(&'a str),
    /// A line that states a key any other way.
    Secret,
    Other,
}

/// What an attribute that is no `crypto` states a key by.
const SECRET_WORDS: [&[u8]; 5] = [b"inline:", b"crypto:", b"key-mgmt:", b"sealed:", b"refused:"];

fn read_line(content: &[u8]) -> Line<'_> {
    let content = trim_bytes(content);
    let Some((kind, rest)) = content.split_first() else { return Line::Other };
    let Some(value) = trim_bytes(rest).strip_prefix(b"=") else { return Line::Other };
    match kind {
        b'k' | b'K' => Line::Secret,
        b'a' | b'A' => {
            let mut parts = value.splitn(2, |byte| *byte == b':');
            let name = parts.next().map(trim_bytes).unwrap_or_default();
            if name.eq_ignore_ascii_case(b"crypto") {
                let value = parts.next().unwrap_or_default();
                return Line::Crypto(std::str::from_utf8(value).unwrap_or_default());
            }
            let states = |word: &&[u8]| {
                value.windows(word.len()).any(|seen| seen.eq_ignore_ascii_case(word))
            };
            if SECRET_WORDS.iter().any(states) {
                Line::Secret
            } else {
                Line::Other
            }
        }
        _ => Line::Other,
    }
}

/// One line of a body and its ending, a CR and an LF each ending one.
struct Ended<'a> {
    content: &'a [u8],
    ending: &'a [u8],
}

fn lines(body: &[u8]) -> impl Iterator<Item = Ended<'_>> {
    body.split_inclusive(|byte| matches!(byte, b'\r' | b'\n')).map(|piece| {
        let content = piece.strip_suffix(b"\n").or_else(|| piece.strip_suffix(b"\r"));
        let content = content.unwrap_or(piece);
        Ended { content, ending: piece.get(content.len()..).unwrap_or_default() }
    })
}

/// What is written of one line.
enum Written {
    AsIs,
    Left,
    As(String),
}

/// `body` with each line as `write` has it, `None` where all stay as they
/// are. The LF of a CRLF goes with the line it ends.
fn rewritten<E>(
    body: &[u8],
    mut write: impl FnMut(Line<'_>) -> Result<Written, E>,
) -> Result<Option<Vec<u8>>, E> {
    if lines(body).all(|line| matches!(read_line(line.content), Line::Other)) {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(body.len());
    let mut cut_at_cr = false;
    for line in lines(body) {
        let ends_the_cut = cut_at_cr && line.content.is_empty() && line.ending == b"\n";
        cut_at_cr = false;
        if ends_the_cut {
            continue;
        }
        match write(read_line(line.content))? {
            Written::AsIs => {
                out.extend_from_slice(line.content);
                out.extend_from_slice(line.ending);
            }
            Written::As(text) => {
                out.extend_from_slice(text.as_bytes());
                out.extend_from_slice(line.ending);
            }
            Written::Left => cut_at_cr = line.ending == b"\r",
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests;
