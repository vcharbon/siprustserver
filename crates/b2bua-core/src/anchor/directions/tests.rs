use super::*;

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
    let told_with = |early| told(SendRecv, SendRecv, before_answer(early));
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
