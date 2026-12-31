//! The SDES key parameters of a `crypto` attribute, read and written
//! (RFC 4568 §6.1, §6.3): what follows the crypto suite,
//! `inline:<key||salt>[|<lifetime>][|<MKI>:<length>] [<session parameters>]`.
//!
//! The reader takes one `inline` key with its lifetime, and the window size
//! hint. Every other parameter of RFC 4568 changes what the packets are, and
//! is refused by name; so is a parameter it does not know, unless a leading
//! dash makes it optional (RFC 4568 §6.3.7). No error holds a byte of what
//! was read.

use core::fmt;

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

use crate::key::{Lifetime, MasterKey};
use crate::suite::Suite;

/// Why key parameters are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SdesError {
    /// Nothing, or a byte that is no visible character nor a blank.
    #[error("not the key parameters of a crypto attribute")]
    Malformed,
    #[error("a key method other than inline")]
    KeyMethod,
    #[error("more than one master key")]
    SeveralKeys,
    /// Base64 off its canonical form (RFC 4568 §6.1): a character outside its
    /// alphabet, padding missing or in excess, bits set after the last byte.
    #[error("a key that is not canonical base64")]
    Base64,
    #[error("a key and salt of another length than the crypto suite's")]
    KeyLength,
    /// 0, over 2^48, or not written as RFC 4568 §9.2 has it.
    #[error("not a master key lifetime")]
    Lifetime,
    #[error("a master key identifier (MKI), which is not supported")]
    Mki,
    #[error("the session parameter KDR, which is not supported")]
    Kdr,
    #[error("the session parameter UNENCRYPTED_SRTP, which is not supported")]
    UnencryptedSrtp,
    #[error("the session parameter UNENCRYPTED_SRTCP, which is not supported")]
    UnencryptedSrtcp,
    #[error("the session parameter UNAUTHENTICATED_SRTP, which is not supported")]
    UnauthenticatedSrtp,
    #[error("the session parameter FEC_ORDER, which is not supported")]
    FecOrder,
    #[error("the session parameter FEC_KEY, which is not supported")]
    FecKey,
    /// Under 64, given twice, or not a number (RFC 4568 §6.3.6).
    #[error("not a window size hint (WSH)")]
    WindowSizeHint,
    #[error("an unknown mandatory session parameter")]
    UnknownParameter,
}

/// What the key parameters of one `crypto` attribute gave.
#[derive(Debug)]
pub struct SdesKey {
    /// The master key, with its lifetime when one is stated.
    pub key: MasterKey,
    /// The replay window the sender suggests (`WSH`, RFC 4568 §6.3.6). A
    /// context keeps its own, [`REPLAY_WINDOW`](crate::REPLAY_WINDOW).
    pub window_size_hint: Option<u32>,
}

/// Key parameters as text, wiped on drop. Its `Debug` prints none of it.
pub struct KeyParams(Zeroizing<String>);

impl KeyParams {
    /// The text to write after the crypto suite.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for KeyParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyParams").finish_non_exhaustive()
    }
}

/// The longest key and salt of a suite, and the text of either: the method,
/// the base64 and the lifetime.
const MAX_KEYING_LEN: usize = 44;
const MAX_TEXT_LEN: usize = 96;

/// The smallest window size (RFC 4568 §9.2).
const MIN_WINDOW: u64 = 64;

/// Reads `params`, what a `crypto` attribute holds after its crypto suite.
pub fn read(suite: Suite, params: &str) -> Result<SdesKey, SdesError> {
    let printable = |byte: u8| byte.is_ascii_graphic() || is_blank(byte.into());
    if !params.bytes().all(printable) {
        return Err(SdesError::Malformed);
    }
    let mut fields = params.split(is_blank).filter(|field| !field.is_empty());
    let key_params = fields.next().ok_or(SdesError::Malformed)?;
    let mut window_size_hint = None;
    for param in fields {
        if let Some(hint) = session_param(param)? {
            if window_size_hint.replace(hint).is_some() {
                return Err(SdesError::WindowSizeHint);
            }
        }
    }
    Ok(SdesKey { key: key_param(suite, key_params)?, window_size_hint })
}

/// `key` as the key parameters of a `crypto` attribute.
pub fn write(key: &MasterKey) -> KeyParams {
    let (master, salt) = key.keying().parts();
    let mut keying = Zeroizing::new(Vec::with_capacity(MAX_KEYING_LEN));
    keying.extend_from_slice(master);
    keying.extend_from_slice(salt);
    let base64 = Zeroizing::new(Base64::encode_string(&keying));
    let mut text = Zeroizing::new(String::with_capacity(MAX_TEXT_LEN));
    text.push_str("inline:");
    text.push_str(&base64);
    if let Some(lifetime) = key.lifetime() {
        let packets = lifetime.packets();
        if packets.is_power_of_two() {
            text.push_str("|2^");
            text.push_str(&packets.trailing_zeros().to_string());
        } else {
            text.push('|');
            text.push_str(&packets.to_string());
        }
    }
    KeyParams(text)
}

const fn is_blank(c: char) -> bool {
    matches!(c, ' ' | '\t')
}

/// The key of `<method>:<key||salt>[|<lifetime>][|<MKI>:<length>]`.
fn key_param(suite: Suite, param: &str) -> Result<MasterKey, SdesError> {
    if param.contains(';') {
        return Err(SdesError::SeveralKeys);
    }
    let (method, info) = param.split_once(':').ok_or(SdesError::Malformed)?;
    if !method.eq_ignore_ascii_case("inline") {
        return Err(SdesError::KeyMethod);
    }
    let mut parts = info.split('|');
    let keying = parts.next().ok_or(SdesError::Malformed)?;
    let mut lifetime = None;
    for part in parts {
        if part.contains(':') {
            return Err(SdesError::Mki);
        }
        if lifetime.replace(read_lifetime(part)?).is_some() {
            return Err(SdesError::Lifetime);
        }
    }
    let key = read_keying(suite, keying)?;
    Ok(match lifetime {
        Some(lifetime) => key.with_lifetime(lifetime),
        None => key,
    })
}

fn read_keying(suite: Suite, base64: &str) -> Result<MasterKey, SdesError> {
    let mut room = Zeroizing::new([0; MAX_KEYING_LEN]);
    let keying = Base64::decode(base64, room.as_mut_slice()).map_err(|error| match error {
        base64ct::Error::InvalidEncoding => SdesError::Base64,
        base64ct::Error::InvalidLength => SdesError::KeyLength,
    })?;
    let (key, salt) = keying.split_at_checked(suite.key_len()).ok_or(SdesError::KeyLength)?;
    MasterKey::new(suite, key, salt).map_err(|_| SdesError::KeyLength)
}

/// A lifetime, a number of packets or a power of two (RFC 4568 §6.1).
fn read_lifetime(text: &str) -> Result<Lifetime, SdesError> {
    let packets = match text.strip_prefix("2^") {
        Some(exponent) => decimal(exponent)
            .and_then(|exponent| u32::try_from(exponent).ok())
            .and_then(|exponent| 1_u64.checked_shl(exponent)),
        None => decimal(text),
    };
    packets.and_then(Lifetime::new).ok_or(SdesError::Lifetime)
}

/// The window size hint of a session parameter, `None` for an optional one
/// this reader does not know, or the refusal of the parameter by its name.
fn session_param(param: &str) -> Result<Option<u32>, SdesError> {
    if param.starts_with('-') {
        return Ok(None);
    }
    let (name, value) = param.split_once('=').unwrap_or((param, ""));
    if name.eq_ignore_ascii_case("WSH") {
        let hint = decimal(value).filter(|size| *size >= MIN_WINDOW);
        let hint = hint.and_then(|size| u32::try_from(size).ok());
        return hint.map(Some).ok_or(SdesError::WindowSizeHint);
    }
    Err(NOT_SUPPORTED
        .iter()
        .find(|(known, _)| name.eq_ignore_ascii_case(known))
        .map_or(SdesError::UnknownParameter, |(_, error)| *error))
}

/// The session parameters of RFC 4568 §6.3 a context does not carry out.
const NOT_SUPPORTED: [(&str, SdesError); 6] = [
    ("KDR", SdesError::Kdr),
    ("UNENCRYPTED_SRTP", SdesError::UnencryptedSrtp),
    ("UNENCRYPTED_SRTCP", SdesError::UnencryptedSrtcp),
    ("UNAUTHENTICATED_SRTP", SdesError::UnauthenticatedSrtp),
    ("FEC_ORDER", SdesError::FecOrder),
    ("FEC_KEY", SdesError::FecKey),
];

/// A decimal number without a leading zero.
fn decimal(text: &str) -> Option<u64> {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    let leading_zero = text.len() > 1 && text.starts_with('0');
    if digits && !leading_zero {
        text.parse().ok()
    } else {
        None
    }
}
