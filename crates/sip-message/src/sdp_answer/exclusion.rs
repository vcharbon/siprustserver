//! The `fmtp` parameters by which two formats of one encoding exclude each
//! other: `mode-set` of AMR and AMR-WB (RFC 4867 §8.3.1) and
//! `packetization-mode` of H.264 (RFC 6184 §8.2.2). A value left out, stated
//! twice or that cannot be read excludes nothing.

use crate::whitespace::trim;

/// The modes a format's parameters allow, one bit each: the codec modes of AMR
/// and AMR-WB, the packetization modes of H.264. Two formats of one encoding
/// exclude each other where they share none.
#[derive(Clone, Copy)]
pub(super) struct Allowed(u16);

impl Allowed {
    pub(super) const ALL: Self = Self(u16::MAX);
    pub(super) const NONE: Self = Self(0);

    /// What the parameters `params` of a format of `encoding` (lower-cased)
    /// allow.
    pub(super) fn by(encoding: &str, params: &str) -> Self {
        let stated = match encoding.split('/').next() {
            Some("amr") => parameter(params, "mode-set").and_then(|set| listed(set, 7)),
            Some("amr-wb") => parameter(params, "mode-set").and_then(|set| listed(set, 8)),
            Some("h264") => parameter(params, "packetization-mode").and_then(|m| one(m, 2)),
            _ => None,
        };
        stated.unwrap_or(Self::ALL)
    }

    pub(super) fn meets(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub(super) fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(super) fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

/// The mode `value` states in digits, 0 to `highest`.
fn one(value: &str, highest: u32) -> Option<Allowed> {
    let digits = Some(trim(value)).filter(|v| v.bytes().all(|b| b.is_ascii_digit()))?;
    let mode = digits.parse::<u32>().ok().filter(|m| *m <= highest)?;
    Some(Allowed(1 << mode))
}

/// The modes the comma-separated `values` state, each 0 to `highest`.
fn listed(values: &str, highest: u32) -> Option<Allowed> {
    values.split(',').try_fold(Allowed::NONE, |all, value| Some(all.with(one(value, highest)?)))
}

/// The value of the parameter `name` where `params` names it once, with one.
fn parameter<'a>(params: &'a str, name: &str) -> Option<&'a str> {
    let mut named = params
        .split(';')
        .map(|p| p.split_once('=').map_or((p, None), |(key, value)| (key, Some(value))))
        .filter(|(key, _)| trim(key).eq_ignore_ascii_case(name));
    match (named.next(), named.next()) {
        (Some((_, value)), None) => value,
        _ => None,
    }
}
