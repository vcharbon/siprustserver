//! What a confirmation costs grows with the dialogs of the leg, not with their
//! pairs.

use call::{Dialog, DialogState, LegState};
use insn_counter::least_of_three;

use super::{retire_losers, Promoted};
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::test_call::{invite, src};

/// The instructions the retirement of `n` losers retires.
fn cost(n: usize) -> u64 {
    let turn = &mut sip_ids::TurnIds::fixed(1);
    let mut call = build_initial_call(&invite("losers"), src(), &B2buaConfig::default(), turn, 0);
    let mut leg = call::testkit::dialled_leg("b-1", "as");
    call::testkit::stage_leg(&mut leg, LegState::Early);
    leg.dialogs = (0..n)
        .map(|k| {
            let tag = format!("{}{k:06}", "f".repeat(32));
            Dialog::new("as", tag.as_str(), DialogState::Early, 1)
        })
        .collect();
    call.b_legs = vec![leg];
    let losers: Vec<_> = call.b_legs[0].dialogs.iter().map(Dialog::id).collect();
    let instructions = least_of_three(|| {
        let losers = losers.clone();
        let (leg_id, winner) = ("b-1".to_string(), "won".to_string());
        retire_losers(&mut call, Promoted { leg_id, winner, losers, crossed_cancel: false });
    });
    assert!(call.b_legs[0].dialogs.iter().all(|d| d.state == DialogState::Retired));
    instructions.expect("a user-space instruction counter")
}

#[test]
fn losers_retire_in_linear_time() {
    let (few, many) = (cost(100), cost(400));
    assert!(many <= 5 * few, "{few} instructions for 100 losers, {many} for 400");
}
