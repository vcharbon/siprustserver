//! The session descriptions a party sends, one session per dialog (RFC 3261
//! §12, RFC 3264 §8).
//!
//! Each description continues the party's previous one on that dialog, the
//! offer of the INVITE that created it where the dialog has none yet: the same
//! `o=` identity, the `sess-version` one up where anything else changed. A
//! description identical to the previous one keeps its version, unless the
//! party's own description states a later one. An answer is computed from the
//! offer it answers ([`answer::answer`]); an offer is the party's own
//! description.

mod answer;

use std::collections::HashMap;

use crate::ServerTxn;

/// A dialog, by the tags of its two ends in either order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct DialogKey(String, String);

impl DialogKey {
    /// The dialog whose ends carry the tags `a` and `b`.
    pub(super) fn of(a: &str, b: &str) -> Self {
        if a <= b {
            Self(a.to_string(), b.to_string())
        } else {
            Self(b.to_string(), a.to_string())
        }
    }

    /// The dialog a request or response belongs to: its From and To tags.
    pub(super) fn of_message(from: Option<&str>, to: Option<&str>) -> Self {
        Self::of(from.unwrap_or_default(), to.unwrap_or_default())
    }

    /// The dialog `uas`'s response under `tag` forms or continues, its own
    /// tag where `tag` is `None`.
    pub(super) fn of_uas(uas: &mut ServerTxn, tag: Option<&str>) -> Self {
        let own = match tag {
            Some(tag) => tag.to_string(),
            None => uas.response_tag(),
        };
        Self::of(uas.request().from().tag().unwrap_or_default(), &own)
    }
}

/// Where a party holds its session (RFC 3264 §8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Stance {
    /// Each stream as the party's own description states it.
    #[default]
    Active,
    /// On hold: a stream it sends and receives becomes send-only, one it
    /// only receives inactive.
    SendOnly,
    /// On hold, every stream inactive.
    Inactive,
}

/// The request a party re-offers its session in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reoffer {
    /// A re-INVITE carrying the offer (RFC 3261 §14.1).
    Reinvite,
    /// An UPDATE carrying the offer (RFC 3311 §5.1).
    Update,
}

/// One description a party sent: its `sess-version`, and the text other than
/// its `o=` line.
#[derive(Debug, Clone)]
struct Sent {
    version: u64,
    rest: String,
}

/// The descriptions one party sent: its initial INVITE's offer, and the last
/// one on each dialog.
#[derive(Debug, Default)]
pub(super) struct Sessions {
    invite: Option<Sent>,
    dialogs: HashMap<DialogKey, Sent>,
    stance: Stance,
}

impl Sessions {
    /// The party's INVITE offering `own`, before any dialog exists.
    pub(super) fn invite(&mut self, own: &str) -> String {
        let (version, rest) = split_origin(own);
        self.invite = Some(Sent { version: version.unwrap_or(0), rest });
        own.to_string()
    }

    /// The party holds its session as `stance` from here.
    pub(super) fn hold(&mut self, stance: Stance) {
        self.stance = stance;
    }

    /// The party's own description `own`, sent as an offer on `dialog`.
    pub(super) fn offer(&mut self, dialog: DialogKey, own: &str) -> String {
        let own = self.stated(own);
        self.stamp(dialog, own)
    }

    /// The party's answer on `dialog` to `offer`, out of its own description
    /// `own`; `own` itself where the offer does not read as a description.
    pub(super) fn answer(&mut self, dialog: DialogKey, own: &str, offer: &[u8]) -> String {
        let own = self.stated(own);
        let text = answer::answer(&own, offer).unwrap_or(own);
        self.stamp(dialog, text)
    }

    /// `own` under the party's stance.
    fn stated(&self, own: &str) -> String {
        use sip_message::sdp_doc::SdpDirection::{Inactive, RecvOnly, SendOnly, SendRecv};
        match self.stance {
            Stance::Active => own.to_string(),
            Stance::SendOnly => answer::restated(own, |d| match d {
                SendRecv | SendOnly => SendOnly,
                RecvOnly | Inactive => Inactive,
            }),
            Stance::Inactive => answer::restated(own, |_| Inactive),
        }
    }

    /// `text` under the `sess-version` that continues `dialog`'s previous
    /// description, recorded as its latest.
    fn stamp(&mut self, dialog: DialogKey, text: String) -> String {
        let (stated, rest) = split_origin(&text);
        let Some(stated) = stated else { return text };
        let previous = self.dialogs.get(&dialog).or(self.invite.as_ref());
        let version = match previous {
            None => stated,
            Some(p) if p.rest == rest && stated <= p.version => p.version,
            Some(p) => p.version + 1,
        };
        self.dialogs.insert(dialog, Sent { version, rest });
        if version == stated {
            text
        } else {
            with_version(&text, version)
        }
    }
}

/// `text`'s `o=` `sess-version`, where it reads, and the text other than its
/// `o=` line.
fn split_origin(text: &str) -> (Option<u64>, String) {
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

/// `text` with its `o=` `sess-version` set to `version`.
fn with_version(text: &str, version: u64) -> String {
    let mut out = String::with_capacity(text.len() + 4);
    let mut done = false;
    for line in text.split_inclusive('\n') {
        match line.strip_prefix("o=") {
            Some(origin) if !done => {
                done = true;
                let end = &origin[origin.trim_end_matches(['\r', '\n']).len()..];
                let mut fields: Vec<&str> =
                    origin.trim_end_matches(['\r', '\n']).split(' ').collect();
                let stamped = version.to_string();
                if let Some(v) = fields.get_mut(2) {
                    *v = &stamped;
                }
                out.push_str(&format!("o={}{end}", fields.join(" ")));
            }
            _ => out.push_str(line),
        }
    }
    out
}

#[cfg(test)]
mod tests;
