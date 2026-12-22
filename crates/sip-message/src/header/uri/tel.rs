//! The SIP URI a `tel` URI converts to (RFC 3261 §19.1.6).

use std::cmp::Ordering;

use crate::char_class::is_user_char;
use crate::sip_str::SipStr;

use super::super::params::ParamValue;
use super::{HostPort, Uri, SIP_SCHEME};

/// The scheme of a telephone number (RFC 3966).
const TEL_SCHEME: &str = "tel";

/// The parameters RFC 2806 and RFC 3966 define whose values may hold a
/// letter, compared case aside; any other is an extension parameter, its
/// value compared as written (RFC 3261 §19.1.6). An `ext` value is digits
/// and visual separators alone.
const DEFINED: &[&str] = &[ISUB, POSTD, PHONE_CONTEXT, "tsp"];

/// `isdn-subaddress`, written first.
const ISUB: &str = "isub";

/// `post-dial`, written after `isdn-subaddress`.
const POSTD: &str = "postd";

/// `extension`, written after `post-dial`.
const EXT: &str = "ext";

/// `context`, written after `extension`.
const PHONE_CONTEXT: &str = "phone-context";

impl Uri {
    /// The `sip:` URI at `authority` that `tel` converts to (RFC 3261
    /// §19.1.6): its whole telephone-subscriber, parameters included, as the
    /// user part, then `;user=phone`. A `tel` URI naming no number by RFC 3966
    /// §3 (`tel:alice`) is a plain user at `authority`: it is written without
    /// `user=phone` (§19.1.1), in its own case. The subscriber is written
    /// canonically, so equivalent `tel` URIs give one SIP URI. Its parameters
    /// go `isub`, `postd`, `ext`, `phone-context`, then the others by name: RFC
    /// 3966 §3 writes `isub` or `ext` first, then the context, then the rest
    /// lexicographically; RFC 3261 §19.1.6 asks for `isub` and `postd` first.
    /// The number, every parameter name and a defined parameter's value are
    /// folded to lower case, an extension parameter's value is kept as
    /// written; each byte a SIP user part does not hold raw (`#`, `:`, `@`,
    /// `[`, `]`, a `%` that opens no escape) is escaped. A `?` part is no part
    /// of the subscriber and is not carried. `None` when `tel` is not a `tel`
    /// URI.
    pub fn sip_from_tel(tel: &Uri, authority: HostPort) -> Option<Self> {
        if !tel.scheme.eq_ignore_ascii_case(TEL_SCHEME) {
            return None;
        }
        let mut params: Vec<(String, String)> =
            tel.params.iter().map(|(name, value)| written_param(name, value)).collect();
        params.sort_by(|(a, _), (b, _)| written_order(a, b));
        let number = is_number(tel.host());
        let named = if number { tel.host().to_ascii_lowercase() } else { tel.host().to_owned() };
        let subscriber = params.iter().fold(named, |mut out, (_, written)| {
            out.push_str(written);
            out
        });
        let user = Some(SipStr::owned(&escaped(&subscriber)));
        let sip = Uri::new(SIP_SCHEME, user, authority);
        let phone = ParamValue::Token(SipStr::from_static("phone"));
        Some(if number { sip.with_param("user", phone) } else { sip })
    }

    /// The number of a `tel` URI, its telephone-subscriber before the
    /// parameters, without its visual separators `-`, `.`, `(` and `)`,
    /// which carry no meaning (RFC 3966 §5.1.1, §5.1.5); every other byte as
    /// written. `None` when this is not a `tel` URI.
    pub fn tel_number(&self) -> Option<String> {
        if !self.scheme.eq_ignore_ascii_case(TEL_SCHEME) {
            return None;
        }
        Some(self.host().chars().filter(|written| !is_visual(*written)).collect())
    }
}

/// A visual separator (RFC 3966 §3 `visual-separator`).
fn is_visual(written: char) -> bool {
    matches!(written, '-' | '.' | '(' | ')')
}

/// Whether `named`, what a `tel` URI names before its parameters, is a number
/// by RFC 3966 §3: `+` then digits, or a local number's hex digits, `*` and
/// `#`, at least one of them, visual separators aside, each raw or escaped. A
/// local number with no `phone-context` is one still.
fn is_number(named: &str) -> bool {
    let Some(named) = Uri::unescaped(named) else { return false };
    let (rest, global) =
        named.strip_prefix(b"+").map_or((named.as_slice(), false), |rest| (rest, true));
    let digit = |c: u8| match global {
        true => c.is_ascii_digit(),
        false => c.is_ascii_hexdigit() || matches!(c, b'*' | b'#'),
    };
    rest.iter().any(|&c| digit(c)) && rest.iter().all(|&c| digit(c) || is_visual(char::from(c)))
}

/// The parameter `name` of value `value` as the subscriber writes it: its
/// name folded, then `(name, ";name[=value]")`.
fn written_param(name: &str, value: &ParamValue) -> (String, String) {
    let name = name.to_ascii_lowercase();
    let defined = DEFINED.contains(&name.as_str());
    let written = match value.as_str() {
        None => format!(";{name}"),
        Some(value) if defined => format!(";{name}={}", value.to_ascii_lowercase()),
        Some(value) => format!(";{name}={value}"),
    };
    (name, written)
}

/// The order of two folded parameter names in the subscriber: `isub`,
/// `postd`, `ext`, `phone-context`, then the others lexically.
fn written_order(a: &str, b: &str) -> Ordering {
    let rank = |name: &str| match name {
        ISUB => 0,
        POSTD => 1,
        EXT => 2,
        PHONE_CONTEXT => 3,
        _ => 4,
    };
    rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
}

/// `subscriber` as a SIP user part: each `%HH` kept, its digits upper case;
/// every other byte outside the user class escaped (RFC 3261 §25.1 `user`).
fn escaped(subscriber: &str) -> String {
    let mut pieces = subscriber.split('%');
    let head = pieces.next().map(escaped_run).unwrap_or_default();
    pieces.fold(head, |mut out, piece| {
        let hex = piece.get(..2).filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
        match hex {
            Some(hex) => {
                out.push('%');
                out.push_str(&hex.to_ascii_uppercase());
                out.push_str(&escaped_run(piece.get(2..).unwrap_or_default()));
            }
            None => {
                push_escape(&mut out, b'%');
                out.push_str(&escaped_run(piece));
            }
        }
        out
    })
}

/// `run`, which holds no `%`, each byte outside the user class escaped.
fn escaped_run(run: &str) -> String {
    run.bytes().fold(String::with_capacity(run.len()), |mut out, b| {
        match is_user_char(b) {
            true => out.push(char::from(b)),
            false => push_escape(&mut out, b),
        }
        out
    })
}

/// `byte` written as `%HH`, its digits upper case (RFC 3986 §2.1).
fn push_escape(out: &mut String, byte: u8) {
    out.push('%');
    let digits = [byte >> 4, byte & 0x0f].into_iter();
    out.extend(
        digits.filter_map(|d| char::from_digit(u32::from(d), 16)).map(|c| c.to_ascii_uppercase()),
    );
}

#[cfg(test)]
mod tests;
