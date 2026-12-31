//! URI equivalence: RFC 3261 §19.1.4 for SIP and SIPS URIs.

use crate::char_class::is_reserved;
use crate::cursor::items;
use crate::ip_literal::ip_host;
use crate::sip_str::SipStr;
use lookup_map::LookupMap;

use super::super::params::{ParamValue, Params};
use super::Uri;

/// The uri-parameters that, present in one URI only, make the two differ
/// (§19.1.4): every other one present in one URI only is ignored.
const DEFAULT_BEARING_PARAMS: [&str; 5] = ["user", "ttl", "method", "maddr", "transport"];

impl Uri {
    /// Whether `self` and `other` name the same resource under RFC 3261
    /// §19.1.4: a SIP URI never matches a SIPS one; the userinfo compares
    /// case-sensitively, every other part case-insensitively; a character
    /// outside the `reserved` set equals its `%HEX HEX` escape; the user,
    /// password, host and port match, a part present on one side only (an
    /// explicit 5060 included) making them differ; an IP-literal host
    /// compares as the address it names (`[::1]` is `[0:0::1]`), and no host
    /// name is resolved; a uri-parameter, its name told as
    /// [`same_uri_param`](Self::same_uri_param) tells it, present on both
    /// sides matches, and
    /// `user`, `ttl`, `method`, `maddr` or `transport` present on one side
    /// only makes them differ, any other one being ignored; a parameter
    /// repeated on one side compares by its first occurrence, the one every
    /// reader of a parameter takes. The escaped headers match as sets, none
    /// ignored, names case-insensitively and values case-insensitively but
    /// for the one §20 compares byte for byte, Call-ID (§20.8). Equivalence
    /// is not transitive.
    ///
    /// A URI of another scheme is equivalent to one of the same scheme, in
    /// any case, whose parts are the same as read.
    pub fn equivalent(&self, other: &Uri) -> bool {
        if !self.scheme.eq_ignore_ascii_case(&other.scheme) {
            return false;
        }
        if !self.is_sip_or_sips() {
            return self.user == other.user
                && self.authority == other.authority
                && self.params == other.params
                && self.headers == other.headers
                && self.opaque_part == other.opaque_part;
        }
        same_part(self.user.as_deref(), other.user.as_deref(), Case::Sensitive)
            && same_host(self.host(), other.host())
            && self.port() == other.port()
            && params_equivalent(&self.params, &other.params)
            && headers_equivalent(&self.headers, &other.headers)
    }

    /// Whether `other` reproduces `self`: the two are
    /// [`equivalent`](Self::equivalent) and carry the same uri-parameters by
    /// name, so §19.1.4 compares every part of each and ignores none. The test
    /// of a URI one message must carry back as another stated it (RFC 3261
    /// §12.2.1.1 places the remote target URI in the Request-URI): order, case
    /// and escaping are free, a parameter dropped or added is not.
    pub fn reproduces(&self, other: &Uri) -> bool {
        let (mine, theirs) = (Named::of(&self.params), Named::of(&other.params));
        let named_in = |from: &Named, to: &Named| {
            from.firsts.iter().all(|(name, _)| to.by_name.contains_key(name.as_str()))
        };
        self.equivalent(other) && named_in(&mine, &theirs) && named_in(&theirs, &mine)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Sensitive,
    Insensitive,
}

/// One unit of URI text once escapes are read: a byte, and whether it was a
/// `reserved` byte written escaped, which stays apart from the same byte
/// written plain.
type Unit = (u8, bool);

/// `text` as units: an escape of a byte outside `reserved` is that byte.
fn units(text: &str) -> Vec<Unit> {
    let bytes = text.as_bytes();
    items(bytes, |i| {
        let b = *bytes.get(i)?;
        let escaped = match bytes.get(i + 1..i + 3) {
            Some(&[h, l]) if b == b'%' => hex_byte(h, l),
            _ => None,
        };
        Some(match escaped {
            Some(byte) => ((byte, is_reserved(byte)), i + 3),
            None => ((b, false), i + 1),
        })
    })
    .collect()
}

fn hex_byte(h: u8, l: u8) -> Option<u8> {
    let digit = |d: u8| char::from(d).to_digit(16).and_then(|v| u8::try_from(v).ok());
    digit(h)?.checked_mul(16)?.checked_add(digit(l)?)
}

/// Two hosts: IP literals as the addresses they name, names as text.
fn same_host(a: &str, b: &str) -> bool {
    match (ip_host(a), ip_host(b)) {
        (Some(a), Some(b)) => a == b,
        (None, None) => same_text(a, b, Case::Insensitive),
        _ => false,
    }
}

fn same_text(a: &str, b: &str, case: Case) -> bool {
    let (a, b) = (units(a), units(b));
    a.len() == b.len()
        && a.iter().zip(&b).all(|(&(x, xe), &(y, ye))| {
            xe == ye && if case == Case::Sensitive { x == y } else { x.eq_ignore_ascii_case(&y) }
        })
}

/// Two optional parts: both absent, or both present and the same text.
fn same_part(a: Option<&str>, b: Option<&str>, case: Case) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => same_text(a, b, case),
        _ => false,
    }
}

fn same_value(a: &ParamValue, b: &ParamValue) -> bool {
    same_part(a.as_str(), b.as_str(), Case::Insensitive)
}

/// A parameter list by name, told as [`Uri::same_uri_param`] tells names: the
/// first parameter of each.
struct Named<'a> {
    firsts: Vec<(String, &'a ParamValue)>,
    by_name: LookupMap<String, &'a ParamValue>,
}

impl<'a> Named<'a> {
    fn of(params: &'a Params) -> Self {
        let mut named = Self { firsts: Vec::new(), by_name: LookupMap::new() };
        for (name, value) in params.iter() {
            let name = Uri::uri_param_name(name);
            if !named.by_name.contains_key(&name) {
                named.by_name.insert(name.clone(), value);
                named.firsts.push((name, value));
            }
        }
        named
    }
}

fn params_equivalent(a: &Params, b: &Params) -> bool {
    let one_way = |from: &Named, to: &Named| {
        from.firsts.iter().all(|(name, value)| match to.by_name.get(name) {
            Some(other) => same_value(value, other),
            None => !DEFAULT_BEARING_PARAMS.contains(&name.as_str()),
        })
    };
    let (a, b) = (Named::of(a), Named::of(b));
    one_way(&a, &b) && one_way(&b, &a)
}

/// The escaped headers of two URIs, as sets: each of one matches a distinct
/// one of the other.
fn headers_equivalent(a: &[(SipStr, Option<SipStr>)], b: &[(SipStr, Option<SipStr>)]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut unmatched: LookupMap<HeaderKey, usize> = LookupMap::new();
    for (name, value) in b {
        let count = unmatched.entry(header_key(name, value.as_deref())).or_default();
        *count = count.saturating_add(1);
    }
    a.iter().all(|(name, value)| {
        let left = unmatched.get_mut(&header_key(name, value.as_deref())).filter(|n| **n > 0);
        left.map(|n| *n = n.saturating_sub(1)).is_some()
    })
}

/// What two escaped headers that match have in common: the units of the name
/// and of the value, letter case aside where §20 compares without it.
type HeaderKey = (Vec<Unit>, Option<Vec<Unit>>);

fn header_key(name: &str, value: Option<&str>) -> HeaderKey {
    let lowered = |text: &str| -> Vec<Unit> {
        units(text).into_iter().map(|(b, escaped)| (b.to_ascii_lowercase(), escaped)).collect()
    };
    let value = value.map(|v| if is_call_id(name) { units(v) } else { lowered(v) });
    (lowered(name), value)
}

/// Whether an escaped header's name is Call-ID, long or compact form.
fn is_call_id(name: &str) -> bool {
    same_text(name, "Call-ID", Case::Insensitive) || same_text(name, "i", Case::Insensitive)
}
