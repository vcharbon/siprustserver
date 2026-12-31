//! The SIP routing index: the keys a call is found by when a message names it
//! only by Call-ID and tag, and the order a lookup probes them in. Pure over
//! the [`Call`] shape, so the live index, the replicated index and every
//! lookup share one grammar.
//!
//! A key's namespace states which side of the B2BUA owns the identity. In a
//! spiral (RFC 3261 §16.3) one call's outgoing leg and another call's
//! incoming leg carry the same Call-ID and From-tag; the namespaces keep the
//! two entries apart, so neither call's index write removes or shadows the
//! other's. The key of a leg with an authenticated peer names that peer: two peers may
//! each hold a dialog under one identity, and neither finds the other's.

use crate::model::Call;

/// The namespaces of the per-identity keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// The incoming (a-) leg's identity: its Call-ID and the caller's From-tag.
    ALeg,
    /// One dialog of an outgoing (b-) leg, by the tag its remote peer chose.
    BDialog,
    /// An outgoing leg's own From-tag. A message whose peer tag is this tag is
    /// that leg's request coming back to this B2BUA; only an incoming leg with
    /// the same identity can be its target.
    BLocal,
    /// An outgoing leg by Call-ID alone (the tag is not part of the key): a
    /// response that names no dialog yet.
    BLeg,
}

/// What a key names of a dialog or a leg: its Call-ID, a tag, and the authenticated
/// peer it is with, if any.
pub(crate) type Named<'a> = (&'a str, &'a str, Option<&'a str>);

impl KeyKind {
    /// What a key of this kind starts with, and whether it names a tag.
    const fn form(self) -> (&'static str, bool) {
        match self {
            KeyKind::ALeg => ("a:", true),
            KeyKind::BDialog => ("b:", true),
            KeyKind::BLocal => ("bl:", true),
            KeyKind::BLeg => ("b:", false),
        }
    }
}

/// Write the `kind` key of `named` into `buf`, replacing its content. A line end,
/// which neither a Call-ID nor a tag holds, comes before the peer's name.
pub(crate) fn write_key(buf: &mut String, kind: KeyKind, (call_id, tag, peer): Named<'_>) {
    buf.clear();
    let (prefix, tagged) = kind.form();
    buf.push_str(prefix);
    buf.push_str(call_id);
    if tagged {
        buf.push('|');
        buf.push_str(tag);
    }
    if let Some(peer) = peer {
        buf.push('\n');
        buf.push_str(peer);
    }
}

/// The length of the `kind` key of `named`.
fn key_len(kind: KeyKind, (call_id, tag, peer): Named<'_>) -> usize {
    let (prefix, tagged) = kind.form();
    let after = |part: &str| part.len().saturating_add(1);
    let tag = if tagged { after(tag) } else { 0 };
    let parts = [prefix.len(), call_id.len(), tag, peer.map_or(0, after)];
    parts.into_iter().fold(0, usize::saturating_add)
}

/// The length `write_key` needs at most for `named`.
pub(crate) fn key_capacity(named: Named<'_>) -> usize {
    key_len(KeyKind::BLocal, named)
}

fn key(kind: KeyKind, named: Named<'_>) -> String {
    let mut buf = String::with_capacity(key_len(kind, named));
    write_key(&mut buf, kind, named);
    buf
}

/// What each index key a call owns names, by its kind.
fn named_by(call: &Call) -> impl Iterator<Item = (KeyKind, Named<'_>)> {
    let a = &call.a_leg;
    let caller = (a.call_id.as_str(), call.a_leg_invite.from_tag.as_str(), a.peer_name());
    let outgoing = call.b_legs.iter().flat_map(|b| {
        let own = |kind, tag| (kind, (b.call_id.as_str(), tag, b.peer_name()));
        let local = b.outbound_invite().map(|invite| own(KeyKind::BLocal, invite.our_tag.as_str()));
        let tags = b.dialogs.iter().map(|d| d.peer_tag.as_str()).filter(|tag| !tag.is_empty());
        let dialogs = tags.map(move |tag| own(KeyKind::BDialog, tag));
        local.into_iter().chain(std::iter::once(own(KeyKind::BLeg, ""))).chain(dialogs)
    });
    std::iter::once((KeyKind::ALeg, caller)).chain(outgoing)
}

/// Every index key a call owns.
pub fn call_index_keys(call: &Call) -> Vec<String> {
    named_by(call).map(|(kind, named)| key(kind, named)).collect()
}

/// The bytes of [`call_index_keys`] together, building none; the count ends
/// once it is past `limit`.
pub fn index_keys_len_within(call: &Call, limit: u64) -> u64 {
    let mut sum = 0_u64;
    for (kind, named) in named_by(call) {
        sum = sum.saturating_add(u64::try_from(key_len(kind, named)).unwrap_or(u64::MAX));
        if sum > limit {
            break;
        }
    }
    sum
}

/// What a message names its call by, when it carries no `callRef` of ours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexLookup<'a> {
    /// A CANCEL: the Call-ID and From-tag of the INVITE it cancels (RFC 3261
    /// §9.1). Only an INVITE this B2BUA received can be cancelled toward it,
    /// so the From-tag is a remote party's tag: the caller's on the incoming
    /// leg, or an outgoing dialog's peer tag for a re-INVITE sent from there.
    /// In a spiral (§16.3) another call's outgoing leg carries this Call-ID
    /// and From-tag as its own; it is never the CANCEL's target.
    Cancel { call_id: &'a str, from_tag: &'a str },
    /// An INVITE with no To-tag: the Call-ID and From-tag of the incoming leg
    /// it opens. A copy of a call's initial INVITE (RFC 3261 §17.2.3) names
    /// that call's incoming leg; nothing else does.
    Invite { call_id: &'a str, from_tag: &'a str },
    /// An in-dialog request (its From-tag) or a response (its To-tag): the tag
    /// the remote peer of the dialog owns, on either side of the B2BUA.
    Peer { call_id: &'a str, tag: &'a str },
    /// An outgoing leg by its Call-ID alone: a Call-ID's message-budget trip
    /// (ADR-0063 §4) names no dialog of it.
    Leg { call_id: &'a str },
}

/// A call an index lookup found, and the namespace of the key that matched:
/// which side of the B2BUA owns the identity the message named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexHit {
    pub call_ref: String,
    pub kind: KeyKind,
}

/// One step of an index lookup, probed in order until one decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// A hit on this key is the answer.
    Resolve(KeyKind),
    /// A hit on this key ends the lookup with no call.
    Refuse(KeyKind),
}

const CANCEL_PROBES: [Probe; 2] = [Probe::Resolve(KeyKind::ALeg), Probe::Resolve(KeyKind::BDialog)];
const INVITE_PROBES: [Probe; 1] = [Probe::Resolve(KeyKind::ALeg)];
const LEG_PROBES: [Probe; 1] = [Probe::Resolve(KeyKind::BLeg)];
const PEER_PROBES: [Probe; 4] = [
    Probe::Resolve(KeyKind::ALeg),
    Probe::Resolve(KeyKind::BDialog),
    Probe::Refuse(KeyKind::BLocal),
    Probe::Resolve(KeyKind::BLeg),
];

impl IndexLookup<'_> {
    /// The probes that resolve this lookup, in order. A CANCEL never resolves
    /// by an outgoing leg's Call-ID alone or by its own tag; an INVITE with no
    /// To-tag resolves by an incoming leg alone, a leg lookup by an outgoing
    /// leg's Call-ID alone. A peer tag that
    /// is an outgoing leg's own tag stops before the Call-ID-only key: the
    /// message belongs to the incoming leg with that identity, and no such
    /// leg is indexed.
    pub fn probes(&self) -> &'static [Probe] {
        match self {
            IndexLookup::Cancel { .. } => &CANCEL_PROBES,
            IndexLookup::Invite { .. } => &INVITE_PROBES,
            IndexLookup::Peer { .. } => &PEER_PROBES,
            IndexLookup::Leg { .. } => &LEG_PROBES,
        }
    }

    /// Write this lookup's `kind` key among the legs with `peer`, the authenticated
    /// one that asks, if any, into `buf`, replacing its content.
    pub fn write_key(&self, kind: KeyKind, peer: Option<&str>, buf: &mut String) {
        let (call_id, tag) = self.identity();
        write_key(buf, kind, (call_id, tag, peer));
    }

    /// A buffer that holds any of this lookup's keys with `peer` without growing.
    pub fn key_buffer(&self, peer: Option<&str>) -> String {
        let (call_id, tag) = self.identity();
        String::with_capacity(key_capacity((call_id, tag, peer)))
    }

    /// The leg of `call` that owns this lookup's `kind` key: the incoming
    /// leg for [`KeyKind::ALeg`], the outgoing leg on this Call-ID for
    /// [`KeyKind::BLeg`], and for [`KeyKind::BDialog`] the outgoing leg on
    /// this Call-ID holding a dialog whose remote tag is this tag. `None`
    /// when `call` holds no such leg, or for [`KeyKind::BLocal`], which
    /// never resolves a call.
    pub fn owning_leg<'c>(&self, kind: KeyKind, call: &'c Call) -> Option<&'c str> {
        let (call_id, tag) = self.identity();
        let mut outgoing = call.b_legs.iter().filter(|b| b.call_id == call_id);
        let leg = match kind {
            KeyKind::ALeg => {
                let a = &call.a_leg;
                let caller_tag = &call.a_leg_invite.from_tag;
                return (a.call_id == call_id && caller_tag == tag).then_some(a.leg_id.as_str());
            }
            KeyKind::BDialog => outgoing.find(|b| b.dialogs.iter().any(|d| d.peer_tag == tag)),
            KeyKind::BLeg => outgoing.next(),
            KeyKind::BLocal => None,
        };
        leg.map(|b| b.leg_id.as_str())
    }

    fn identity(&self) -> (&str, &str) {
        match *self {
            IndexLookup::Cancel { call_id, from_tag }
            | IndexLookup::Invite { call_id, from_tag } => (call_id, from_tag),
            IndexLookup::Peer { call_id, tag } => (call_id, tag),
            IndexLookup::Leg { call_id } => (call_id, ""),
        }
    }
}
