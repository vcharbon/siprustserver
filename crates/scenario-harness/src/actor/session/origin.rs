//! The `o=` line of a party's descriptions (RFC 4566 §5.2): its
//! `sess-version`, and the one break of its continuity a party may be drawn
//! to make on purpose (RFC 3264 §8).

/// A break of a party's own `o=` continuity, made once, on a description of a
/// new exchange on a dialog the party already described (RFC 3264 §8). The
/// party is non-compliant on its own dialog; the far party must receive the
/// description continuing the session it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginBreak {
    /// A version below the party's previous one.
    VersionBack,
    /// The previous version over a changed description.
    SameVersion,
    /// Another username under the same sess-id, kept from then on.
    Username,
    /// Another address under the same sess-id, kept from then on.
    Address,
}

/// The address an [`OriginBreak::Address`] moves the origin to (RFC 5737).
const MOVED_ADDRESS: &str = "198.51.100.1";

impl OriginBreak {
    /// Every break.
    pub const ALL: [OriginBreak; 4] = [
        OriginBreak::VersionBack,
        OriginBreak::SameVersion,
        OriginBreak::Username,
        OriginBreak::Address,
    ];

    /// The break's name in a draw's notes.
    pub fn label(self) -> &'static str {
        match self {
            OriginBreak::VersionBack => "back",
            OriginBreak::SameVersion => "same",
            OriginBreak::Username => "user",
            OriginBreak::Address => "addr",
        }
    }

    /// The version a description states under this break after the party's
    /// `previous` one, `changed` whether it describes anything else; `None`
    /// where the break cannot be made on it: no version below 0, no same
    /// version over a repeat (a repeat keeps its version lawfully).
    pub(super) fn version(self, previous: u64, changed: bool) -> Option<u64> {
        match self {
            OriginBreak::VersionBack => previous.checked_sub(1),
            OriginBreak::SameVersion => changed.then_some(previous),
            OriginBreak::Username | OriginBreak::Address => {
                Some(if changed { previous + 1 } else { previous })
            }
        }
    }

    /// Whether the break moves an identity field, which every later
    /// description of the party on that dialog keeps.
    pub(super) fn moves(self) -> bool {
        matches!(self, OriginBreak::Username | OriginBreak::Address)
    }
}

/// `text`'s `o=` `sess-version`, where it reads, and the text other than its
/// `o=` line.
pub(super) fn split_origin(text: &str) -> (Option<u64>, String) {
    let mut version = None;
    let mut rest = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        match line.strip_prefix("o=") {
            Some(origin) if version.is_none() => {
                version = origin.split_whitespace().nth(2).and_then(|v| v.parse().ok());
            }
            _ => rest.push_str(line),
        }
    }
    (version, rest)
}

/// `text` with its first `o=` line stating `version`, and the identity field
/// `moved` names moved where it names one.
pub(super) fn restamped(text: &str, version: u64, moved: Option<OriginBreak>) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut done = false;
    for line in text.split_inclusive('\n') {
        match line.strip_prefix("o=") {
            Some(origin) if !done => {
                done = true;
                let value = origin.trim_end_matches(['\r', '\n']);
                let end = &origin[value.len()..];
                out.push_str(&format!("o={}{end}", restamped_value(value, version, moved)));
            }
            _ => out.push_str(line),
        }
    }
    out
}

/// The `o=` value `value` stating `version`, its username or address moved
/// where `moved` names one.
fn restamped_value(value: &str, version: u64, moved: Option<OriginBreak>) -> String {
    let mut fields: Vec<String> = value.split(' ').map(str::to_string).collect();
    if let Some(v) = fields.get_mut(2) {
        *v = version.to_string();
    }
    match moved {
        Some(OriginBreak::Username) => {
            if let Some(user) = fields.get_mut(0) {
                user.push_str("-moved");
            }
        }
        Some(OriginBreak::Address) => {
            if let Some(address) = fields.get_mut(5) {
                *address = MOVED_ADDRESS.to_string();
            }
        }
        _ => {}
    }
    fields.join(" ")
}
