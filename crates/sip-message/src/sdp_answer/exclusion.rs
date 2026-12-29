//! The `fmtp` parameters by which two formats of one encoding exclude each
//! other: `mode-set` of AMR and AMR-WB (RFC 4867 §8.3.1), `packetization-mode`
//! and the sub-profile of `profile-level-id` of H.264 (RFC 6184 §8.2.2). A
//! value that cannot be read, or stated twice, excludes nothing.

use crate::whitespace::trim;

/// The configurations a format's parameters allow, one bit each: an AMR or
/// AMR-WB mode, or an H.264 packetization mode under one sub-profile. Two
/// formats of one encoding exclude each other where they share none.
#[derive(Clone, Copy)]
pub(super) struct Allowed(u64);

impl Allowed {
    pub(super) const ALL: Self = Self(u64::MAX);
    pub(super) const NONE: Self = Self(0);

    /// What the parameters `params` of a format of `encoding` (lower-cased)
    /// allow. A `mode-set` or a `profile-level-id` left out allows every one,
    /// a `packetization-mode` left out allows 0 (RFC 6184 §8.1).
    pub(super) fn by(encoding: &str, params: &str) -> Self {
        match name(encoding) {
            "amr" | "amr-wb" => {
                mode_set(encoding, params).and_then(|s| modes(encoding, s)).unwrap_or(Self::ALL)
            }
            "h264" => h264(params),
            _ => Self::ALL,
        }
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

/// The `mode-set` value the parameters `params` of an AMR or AMR-WB format
/// state, where it can be read; `None` for any other encoding.
pub(super) fn mode_set<'a>(encoding: &str, params: &'a str) -> Option<&'a str> {
    match parameter(params, "mode-set") {
        Parameter::Stated(set) if modes(encoding, set).is_some() => Some(set),
        _ => None,
    }
}

/// `params` with `set` as the value of its `mode-set`.
pub(super) fn with_mode_set(params: &str, set: &str) -> String {
    let stated: Vec<String> = params
        .split(';')
        .map(|p| match p.split_once('=') {
            Some((k, _)) if trim(k).eq_ignore_ascii_case("mode-set") => format!("{k}={set}"),
            _ => p.to_string(),
        })
        .collect();
    stated.join(";")
}

fn name(encoding: &str) -> &str {
    encoding.split('/').next().unwrap_or_default()
}

/// The modes a `mode-set` value lists (RFC 4867 §8.1: 0 to 7 for AMR, §8.2: 0
/// to 8 for AMR-WB), or `None` where it is not such a list.
fn modes(encoding: &str, set: &str) -> Option<Allowed> {
    let highest = match name(encoding) {
        "amr" => 7,
        "amr-wb" => 8,
        _ => return None,
    };
    let mut listed = Allowed::NONE;
    for mode in set.split(',') {
        let mode = trim(mode).parse::<u32>().ok().filter(|m| *m <= highest)?;
        listed = listed.with(Allowed(1 << mode));
    }
    Some(listed)
}

/// The sub-profiles [`sub_profile`] numbers.
const SUB_PROFILES: u32 = 12;

fn h264(params: &str) -> Allowed {
    let modes = match parameter(params, "packetization-mode") {
        Parameter::Absent | Parameter::Stated("0") => 0..=0,
        Parameter::Stated("1") => 1..=1,
        Parameter::Stated("2") => 2..=2,
        Parameter::Stated(_) | Parameter::Unreadable => 0..=2,
    };
    let profile = match parameter(params, "profile-level-id") {
        Parameter::Stated(id) => sub_profile(id),
        Parameter::Absent | Parameter::Unreadable => None,
    };
    let profiles: u64 = profile.map_or((1 << SUB_PROFILES) - 1, |p| 1 << p);
    modes.fold(Allowed::NONE, |all, mode| all.with(Allowed(profiles << (mode * SUB_PROFILES))))
}

/// The sub-profile a `profile-level-id` names, as its row in RFC 6184 §8.1
/// table 5, the level excluded; `None` for an identifier the table does not
/// list, which may name coding tools several profiles share.
fn sub_profile(id: &str) -> Option<u32> {
    if id.len() != 6 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let [_, idc, iop, _level] = u32::from_str_radix(id, 16).ok()?.to_be_bytes();
    Some(match idc {
        0x42 if iop & 0x4F == 0x40 => 0,
        0x4D if iop & 0x8F == 0x80 => 0,
        0x58 if iop & 0xCF == 0xC0 => 0,
        0x42 if iop & 0x4F == 0x00 => 1,
        0x58 if iop & 0xCF == 0x80 => 1,
        0x4D if iop & 0xAF == 0x00 => 2,
        0x58 if iop & 0xCF == 0x00 => 3,
        0x64 if iop == 0x00 => 4,
        0x6E if iop == 0x00 => 5,
        0x7A if iop == 0x00 => 6,
        0xF4 if iop == 0x00 => 7,
        0x6E if iop == 0x10 => 8,
        0x7A if iop == 0x10 => 9,
        0xF4 if iop == 0x10 => 10,
        0x2C if iop == 0x10 => 11,
        _ => return None,
    })
}

/// One parameter as an `fmtp` attribute states it.
enum Parameter<'a> {
    Absent,
    Stated(&'a str),
    /// Named without a value, or more than once.
    Unreadable,
}

/// The parameter `name` (lower-case) of `params`.
fn parameter<'a>(params: &'a str, name: &str) -> Parameter<'a> {
    let mut found = Parameter::Absent;
    for stated in params.split(';') {
        let (key, value) = match stated.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            None => (stated, None),
        };
        if !trim(key).eq_ignore_ascii_case(name) {
            continue;
        }
        found = match (found, value) {
            (Parameter::Absent, Some(value)) => Parameter::Stated(trim(value)),
            _ => Parameter::Unreadable,
        };
    }
    found
}
