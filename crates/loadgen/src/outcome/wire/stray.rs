//! A stray a side of the call sends: a request on a Call-ID its setup did not
//! use, or whose To names a tag its setup never did, and the answer it draws.
//! It belongs to no dialog of the call (RFC 3261 §12.2.2), so the call's facts
//! read neither.

use sip_message::sniff::{from_tag, Identity};

use super::{untagged, WireFacts};
use crate::mux::{Datagram, Dir};

impl WireFacts {
    /// Whether `id`, crossing the caller in `dir`, is a request the caller
    /// sent beside its setup's dialogs or the answer to one.
    pub(super) fn caller_stray(&self, dir: Dir, id: &Identity<'_>) -> bool {
        self.call_id.is_some()
            && own(dir, id)
            && !self.answers_setup(id)
            && beside(id, self.call_id.as_slice(), &self.setup_tags)
    }

    /// Learn the tag a response to the caller's setup names in `d`: its To,
    /// the peer's on one dialog.
    pub(super) fn caller_setup(&mut self, dir: Dir, d: &Datagram<'_>) {
        let id = d.id();
        if matches!(dir, Dir::In) && id.status.is_some() && self.answers_setup(id) {
            learn(&mut self.setup_tags, id.to_tag.unwrap_or_default());
        }
    }

    /// Whether `id`, crossing the leg `role` in `dir`, is a request that leg
    /// sent beside its dialogs or the answer to one.
    pub(super) fn leg_stray(&self, role: &str, dir: Dir, id: &Identity<'_>) -> bool {
        let Some(leg) = self.legs.iter().find(|l| l.role == role) else { return false };
        own(dir, id) && beside(id, &leg.setup_call_ids, &leg.setup_tags)
    }

    /// Learn what the setup of the leg `role` names in `d`: the Call-ID and
    /// From of an initial INVITE it takes on a new Call-ID, the To of a
    /// response it sends to the one that opened it.
    pub(super) fn leg_setup(&mut self, role: &str, dir: Dir, d: &Datagram<'_>) {
        let id = d.id();
        let Some(leg) = self.legs.iter_mut().find(|l| l.role == role) else { return };
        match (dir, id.status) {
            (Dir::In, None) if initial_invite(id) => {
                if learn(&mut leg.setup_call_ids, id.call_id.unwrap_or_default()) {
                    learn(&mut leg.setup_tags, &from_tag(d.raw()));
                }
            }
            (Dir::Out, Some(_)) if leg.opened_by(id) => {
                learn(&mut leg.setup_tags, id.to_tag.unwrap_or_default());
            }
            _ => {}
        }
    }
}

/// Whether `id` is an INVITE that opens a dialog: its To has no tag.
fn initial_invite(id: &Identity<'_>) -> bool {
    id.method == Some("INVITE") && untagged(id)
}

/// Keep `name` among `names`, once; an empty one names nothing. Returns
/// whether `name` is new.
fn learn(names: &mut Vec<String>, name: &str) -> bool {
    let new = !name.is_empty() && !names.iter().any(|n| n == name);
    if new {
        names.push(name.to_string());
    }
    new
}

/// Whether `id`, crossing a side in `dir`, is the side's own: a request it
/// sent or a response it took.
fn own(dir: Dir, id: &Identity<'_>) -> bool {
    matches!((dir, id.status), (Dir::Out, None) | (Dir::In, Some(_)))
}

/// Whether `id` is on a Call-ID none of `call_ids` is, or its To names a tag
/// none of `tags` is.
fn beside(id: &Identity<'_>, call_ids: &[String], tags: &[String]) -> bool {
    let named = |names: &[String], n: &str| names.iter().any(|k| k == n);
    let foreign_tag = |t: &str| !t.is_empty() && !named(tags, t);
    !id.call_id.is_some_and(|c| named(call_ids, c)) || id.to_tag.is_some_and(foreign_tag)
}
