//! A caller-facing dialog stands for one callee dialog after another as the
//! call's legs fail: finding the one a request of the caller continues on
//! costs in proportion to the legs, never to their square.

use call::helpers::{resolve_relay_peer, RelayPeer};
use call::model::*;
use insn_counter::least_of_three;

use crate::model_helpers::settled_call;

/// A call whose caller's dialog fronted a dialog of each of `n` legs, every
/// one ended, and the id of the caller's dialog.
fn rerouted(n: usize) -> (Call, DialogId) {
    let mut call = settled_call();
    let mut leg = call.b_legs.first().expect("the callee's leg").clone();
    for d in leg.dialogs.iter_mut() {
        d.state = DialogState::Ended(DialogEnd::PeerBye);
    }
    let ours = leg.outbound_invite().expect("a dialled leg").our_tag.clone();
    let callee = leg.dialogs.iter().find(|d| d.our_tag == ours).expect("its dialog");
    let peer_tag = callee.peer_tag.clone();
    call.active_peer = None;
    call.b_legs = (0..n)
        .map(|k| Leg { leg_id: format!("b-w0-another-boot-{k:06}"), ..leg.clone() })
        .collect();
    let fronts = call
        .b_legs
        .iter()
        .map(|l| PeerDialog { leg_id: l.leg_id.clone(), peer_tag: peer_tag.clone() })
        .collect();
    let face = call.a_leg.dialogs.iter_mut().next().expect("the caller's dialog");
    face.fronts = fronts;
    let id = face.id();
    (call, id)
}

#[test]
fn the_callee_dialog_a_request_continues_on_is_found_in_linear_time() {
    let cost = |n: usize| {
        let (call, source) = rerouted(n);
        let last = call.b_legs.last().expect("the last leg").leg_id.clone();
        least_of_three(|| match resolve_relay_peer(&call, &call.a_leg.leg_id, Some(&source)) {
            RelayPeer::Leg { leg_id, dialog: Some(_) } => assert_eq!(leg_id, last),
            other => panic!("the last fronted dialog, ended as it is: {other:?}"),
        })
        .expect("a user-space instruction counter")
    };
    let (few, many) = (cost(200), cost(800));
    assert!(many <= 5 * few, "{few} instructions over 200 legs, {many} over 800");
}
