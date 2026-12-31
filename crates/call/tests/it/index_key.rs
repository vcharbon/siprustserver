//! SIP routing index tests: a call's keys and the probe order of a lookup.

use crate::common::representative_call;
use call::{call_index_keys, index_keys_len_within, IndexLookup, KeyKind, LegPeer, Probe};

#[test]
fn index_keys_cover_every_leg_and_dialog() {
    let call = representative_call();
    let keys = call_index_keys(&call);
    assert_eq!(
        keys,
        vec![
            "a:call-id-deadbeef@example.com|alice-from-tag-001".to_string(),
            "bl:b-leg-call-id-fedcba@b2bua|b2bua-from-tag-bleg-5544".to_string(),
            "b:b-leg-call-id-fedcba@b2bua".to_string(),
            "b:b-leg-call-id-fedcba@b2bua|bob-to-tag-007".to_string(),
        ]
    );
}

/// The keys a lookup probes, in order, as it writes them.
fn probed(lookup: IndexLookup<'_>, peer: Option<&str>) -> Vec<(bool, String)> {
    let mut buf = lookup.key_buffer(peer);
    let capacity = buf.capacity();
    lookup
        .probes()
        .iter()
        .map(|probe| {
            let (refuse, kind) = match *probe {
                Probe::Resolve(kind) => (false, kind),
                Probe::Refuse(kind) => (true, kind),
            };
            lookup.write_key(kind, peer, &mut buf);
            assert_eq!(buf.capacity(), capacity, "the key buffer never grows");
            (refuse, buf.clone())
        })
        .collect()
}

/// A CANCEL probes the remote parties' tags only; a peer tag also stops at an
/// outgoing leg's own tag before falling back to its Call-ID.
#[test]
fn lookups_probe_in_order() {
    assert_eq!(
        probed(IndexLookup::Cancel { call_id: "x", from_tag: "f" }, None),
        vec![(false, "a:x|f".into()), (false, "b:x|f".into())]
    );
    assert_eq!(
        probed(IndexLookup::Peer { call_id: "x", tag: "t" }, None),
        vec![
            (false, "a:x|t".into()),
            (false, "b:x|t".into()),
            (true, "bl:x|t".into()),
            (false, "b:x".into()),
        ]
    );
}

/// A key's namespace names the leg that owns it: the incoming leg, or the
/// outgoing leg on the Call-ID (holding the dialog, for a dialog key).
#[test]
fn a_matched_key_names_the_leg_that_owns_it() {
    let call = representative_call();
    let a =
        IndexLookup::Peer { call_id: "call-id-deadbeef@example.com", tag: "alice-from-tag-001" };
    let b_call_id = "b-leg-call-id-fedcba@b2bua";
    let bob = IndexLookup::Peer { call_id: b_call_id, tag: "bob-to-tag-007" };
    let untagged = IndexLookup::Peer { call_id: b_call_id, tag: "" };
    let own = IndexLookup::Peer { call_id: b_call_id, tag: "b2bua-from-tag-bleg-5544" };
    assert_eq!(a.owning_leg(KeyKind::ALeg, &call), Some("a"));
    assert_eq!(bob.owning_leg(KeyKind::BDialog, &call), Some("b-1"));
    assert_eq!(untagged.owning_leg(KeyKind::BLeg, &call), Some("b-1"));
    assert_eq!(own.owning_leg(KeyKind::BLocal, &call), None, "an own tag resolves no leg");
    assert_eq!(bob.owning_leg(KeyKind::ALeg, &call), None, "not the incoming identity");
    let stranger = IndexLookup::Peer { call_id: b_call_id, tag: "carol" };
    assert_eq!(stranger.owning_leg(KeyKind::BDialog, &call), None, "no dialog with that tag");
}

/// Two peers that hold a dialog under one identity each find their own, and nobody
/// who is not authenticated finds either.
#[test]
fn a_key_names_the_authenticated_peer_of_its_leg() {
    let mut call = representative_call();
    let unnamed = call_index_keys(&call);
    call.a_leg.peer = Some(Box::new(LegPeer::named("box7")));
    call.b_legs[0].peer = Some(Box::new(LegPeer::named("box8")));
    let keys = call_index_keys(&call);
    let named = |at: usize, peer: &str| format!("{}\n{peer}", unnamed[at]);
    assert_eq!(keys[0], named(0, "box7"));
    assert_eq!(keys[1..], [named(1, "box8"), named(2, "box8"), named(3, "box8")]);
    let lookup =
        IndexLookup::Peer { call_id: "call-id-deadbeef@example.com", tag: "alice-from-tag-001" };
    let first = |peer| probed(lookup, peer)[0].1.clone();
    assert_eq!(first(Some("box7")), keys[0]);
    assert_eq!(first(None), unnamed[0]);
    assert_ne!(first(Some("box8")), keys[0]);
}

/// The bytes counted are those of the keys, whatever their kind and with a peer or without; a
/// count past its limit says so.
#[test]
fn the_length_counted_is_the_keys_own() {
    let mut call = representative_call();
    for peer in [None, Some("box8")] {
        call.b_legs[0].peer = peer.map(|name| Box::new(LegPeer::named(name)));
        let bytes = call_index_keys(&call).iter().map(|key| key.len() as u64).sum();
        assert_eq!(index_keys_len_within(&call, u64::MAX), bytes, "{peer:?}");
        assert!(index_keys_len_within(&call, bytes - 1) >= bytes, "{peer:?}");
    }
}
