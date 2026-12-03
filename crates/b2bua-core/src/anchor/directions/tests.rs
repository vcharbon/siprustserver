use super::*;

use crate::anchor::Crossing;
use Direction::{Inactive, RecvOnly, SendOnly, SendRecv};

#[test]
fn the_narrowest_of_two_directions_sends_and_receives_where_both_do() {
    assert_eq!(SendRecv.narrowed(SendOnly), SendOnly);
    assert_eq!(SendOnly.narrowed(RecvOnly), Inactive);
    assert_eq!(RecvOnly.narrowed(SendRecv), RecvOnly);
    assert_eq!(SendRecv.narrowed(SendRecv), SendRecv);
}

#[test]
fn a_mirrored_direction_swaps_sending_and_receiving() {
    assert_eq!(SendOnly.mirrored(), RecvOnly);
    assert_eq!(RecvOnly.mirrored(), SendOnly);
    assert_eq!(SendRecv.mirrored(), SendRecv);
    assert_eq!(Inactive.mirrored(), Inactive);
}

/// `P-Early-Media` narrows both sides (RFC 5009): `sendonly` lets media flow
/// toward the caller only, `recvonly` toward the callee only.
#[test]
fn early_media_narrows_both_sides() {
    let told_with =
        |early| told(SendRecv, SendRecv, allowed(false, early, MediaBeforeAnswer::default()));
    assert_eq!(told_with(None), [SendRecv, SendRecv]);
    assert_eq!(told_with(Some(SendRecv)), [SendRecv, SendRecv]);
    assert_eq!(told_with(Some(SendOnly)), [RecvOnly, SendOnly]);
    assert_eq!(told_with(Some(RecvOnly)), [SendOnly, RecvOnly]);
    assert_eq!(told_with(Some(Inactive)), [Inactive, Inactive]);
}

#[test]
fn the_descriptions_own_directions_narrow_too() {
    assert_eq!(told(SendOnly, SendRecv, SendOnly), [Inactive, SendOnly]);
    assert_eq!(told(SendRecv, RecvOnly, SendOnly), [RecvOnly, Inactive]);
}

const DIRECTIONS: [Direction; 4] = [SendRecv, SendOnly, RecvOnly, Inactive];
const EARLY_MEDIA: [Option<Direction>; 5] =
    [None, Some(SendRecv), Some(SendOnly), Some(RecvOnly), Some(Inactive)];
const CROSSINGS: [Crossing; 2] = [Crossing::Allowed, Crossing::Withheld];

/// Whether a party stating `direction` sends, and whether it receives
/// (RFC 3264 §6.1).
fn sends_and_receives(direction: Direction) -> (bool, bool) {
    match direction {
        SendRecv => (true, true),
        SendOnly => (true, false),
        RecvOnly => (false, true),
        Inactive => (false, false),
    }
}

/// Whether `P-Early-Media` stating `early_media` (from the callee's view)
/// lets early media cross toward the callee, and toward the caller
/// (RFC 5009 §8): stating none lets both.
fn early_media_lets(early_media: Option<Direction>) -> (bool, bool) {
    match early_media {
        None | Some(SendRecv) => (true, true),
        Some(SendOnly) => (false, true),
        Some(RecvOnly) => (true, false),
        Some(Inactive) => (false, false),
    }
}

/// What crosses each way, the caller's media toward the callee first.
type Crossed = (bool, bool);

/// One case of the rule: each party's description, the early dialog's
/// `P-Early-Media`, the policy, and whether the call is answered.
#[derive(Clone, Copy, Debug)]
struct Case {
    caller: Direction,
    callee: Direction,
    early_media: Option<Direction>,
    policy: MediaBeforeAnswer,
    answered: bool,
}

impl Case {
    /// Media crosses one way exactly when the sender's description sends,
    /// the receiver's receives, and the call is answered or both the policy
    /// and `P-Early-Media` let that way cross.
    fn oracle(self) -> Crossed {
        let (caller_sends, caller_receives) = sends_and_receives(self.caller);
        let (callee_sends, callee_receives) = sends_and_receives(self.callee);
        let (toward_callee, toward_caller) = early_media_lets(self.early_media);
        let from_caller = self.policy.from_caller == Crossing::Allowed;
        let from_callee = self.policy.from_callee == Crossing::Allowed;
        (
            caller_sends && callee_receives && (self.answered || (from_caller && toward_callee)),
            callee_sends && caller_receives && (self.answered || (from_callee && toward_caller)),
        )
    }

    /// The directions the code tells the relay for the caller side and the
    /// callee side.
    fn told(self) -> [Direction; 2] {
        let allowed = allowed(self.answered, self.early_media, self.policy);
        told(self.caller, self.callee, allowed)
    }

    /// What crosses through a relay that withholds media only toward a
    /// side told it receives nothing; each party sends as its description
    /// states.
    fn through_a_relay_that_withholds_toward_a_side(self) -> Crossed {
        let [to_caller, to_callee] = self.told();
        let (caller_sends, _) = sends_and_receives(self.caller);
        let (callee_sends, _) = sends_and_receives(self.callee);
        (
            caller_sends && sends_and_receives(to_callee).1,
            callee_sends && sends_and_receives(to_caller).1,
        )
    }

    /// What crosses through a relay that also drops what a side sends
    /// against the direction it is told.
    fn through_a_relay_that_also_drops_from_a_side(self) -> Crossed {
        let [to_caller, to_callee] = self.told();
        let (caller_sends, _) = sends_and_receives(self.caller);
        let (callee_sends, _) = sends_and_receives(self.callee);
        let (caller_side_sends, caller_side_receives) = sends_and_receives(to_caller);
        let (callee_side_sends, callee_side_receives) = sends_and_receives(to_callee);
        (
            caller_sends && caller_side_sends && callee_side_receives,
            callee_sends && callee_side_sends && caller_side_receives,
        )
    }
}

/// Every case of the rule: 4 × 4 descriptions, `P-Early-Media` absent or
/// each of its four directions, each way of the policy allowed or
/// withheld, before or after the answer.
fn every_case() -> Vec<Case> {
    let mut cases = Vec::new();
    for caller in DIRECTIONS {
        for callee in DIRECTIONS {
            for early_media in EARLY_MEDIA {
                for from_caller in CROSSINGS {
                    for from_callee in CROSSINGS {
                        for answered in [false, true] {
                            let policy = MediaBeforeAnswer { from_caller, from_callee };
                            cases.push(Case { caller, callee, early_media, policy, answered });
                        }
                    }
                }
            }
        }
    }
    cases
}

/// What the code tells crosses as the rule states, each way, through
/// either relay the module names, in every case: before the answer the
/// policy and `P-Early-Media` each bound a way, from the answer on the
/// descriptions alone do.
#[test]
fn each_way_crosses_exactly_where_the_descriptions_the_policy_and_early_media_let_it() {
    let cases = every_case();
    assert_eq!(cases.len(), 640);
    for case in cases {
        let want = case.oracle();
        assert_eq!(case.through_a_relay_that_withholds_toward_a_side(), want, "{case:?}");
        assert_eq!(case.through_a_relay_that_also_drops_from_a_side(), want, "{case:?}");
    }
}
