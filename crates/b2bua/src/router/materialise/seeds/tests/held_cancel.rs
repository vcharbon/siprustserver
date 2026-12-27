//! A b-leg's client seed opens on the provisional its record holds, and
//! carries the CANCEL the record says was sent as it left.

use super::*;

/// The b-leg client seed's `provisional` flag and the `Reason` lines of the
/// CANCEL it carries (`None`: no CANCEL).
fn client_cancel(seeds: &[TxnSeed]) -> (bool, Option<Vec<String>>) {
    seeds
        .iter()
        .find_map(|s| match s {
            TxnSeed::ClientInvite { provisional, cancel, .. } => Some((
                *provisional,
                cancel.as_ref().map(|c| {
                    assert_eq!(c.method(), "CANCEL");
                    c.raw(header::HeaderName::Reason).map(str::to_string).collect()
                }),
            )),
            _ => None,
        })
        .expect("a client seed")
}

/// A b-leg INVITE with no dialog on record drew no provisional the record
/// knows of: its seed opens `Trying`, so a CANCEL on it waits (RFC 3261 §9.1).
#[test]
fn a_b_leg_with_no_dialog_seeds_its_invite_with_no_provisional() {
    let call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(b_handle(B_BRANCH, 1))));
    assert_eq!(client_cancel(&seeds_for(&call, 0)), (false, None));
}

/// An early dialog is the record of a provisional.
#[test]
fn an_early_b_leg_seeds_its_invite_with_a_provisional() {
    let call = call_with(LegState::Early, b_leg(LegState::Early, Some(b_handle(B_BRANCH, 1))));
    assert_eq!(client_cancel(&seeds_for(&call, 0)), (true, None));
}

/// The CANCEL of `handle`'s INVITE stating `Reason: Q.850;cause=16`, as it
/// left.
fn cancel_image(handle: &call::SentRequest) -> Vec<u8> {
    let invite = parse_request(&handle.image, &ImageReads::default()).expect("the INVITE reads");
    let reason = SipHeader { name: "Reason".to_string().into(), value: "Q.850;cause=16".into() };
    let handle = InviteClientTransactionHandle { original_invite: invite };
    generate_cancel(&handle, &[reason]).expect("the CANCEL builds").image().to_vec()
}

/// A CANCEL the record says was sent rides the seed as it left, the `Reason`
/// it stated included, held until a provisional: with one on record the seed
/// opens as an INVITE that drew none, so the INVITE re-sent at the seed draws
/// the callee's latest provisional, which releases the CANCEL, or its final.
/// A record holding no image of it rebuilds it, stating nothing more.
#[test]
fn a_cancelled_b_leg_seeds_its_held_cancel_as_it_left() {
    let handle = b_handle(B_BRANCH, 1);
    let sent = cancel_image(&handle);
    let mut call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(handle.clone())));
    call::helpers::record_cancel_sent(&mut call, "b-1", Some(sent.clone()));
    assert_eq!(
        client_cancel(&seeds_for(&call, 0)),
        (false, Some(vec!["Q.850;cause=16".to_string()]))
    );

    let mut call = call_with(LegState::Early, b_leg(LegState::Early, Some(handle.clone())));
    call::helpers::record_cancel_sent(&mut call, "b-1", Some(sent));
    assert_eq!(
        client_cancel(&seeds_for(&call, 0)),
        (false, Some(vec!["Q.850;cause=16".to_string()]))
    );

    let mut call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(handle)));
    call::helpers::record_cancel_sent(&mut call, "b-1", None);
    assert_eq!(client_cancel(&seeds_for(&call, 0)), (false, Some(Vec::new())));
}

/// An INVITE whose bound ended with no node serving it is not sent again, so
/// the provisional on record is the one that lets its CANCEL leave (RFC 3261
/// §9.1).
#[test]
fn a_cancelled_b_leg_past_its_bound_seeds_the_provisional_on_record() {
    for (state, provisional) in [(LegState::Early, true), (LegState::Trying, false)] {
        let mut leg = b_leg(state, Some(b_handle(B_BRANCH, 1)));
        leg.invite.as_mut().expect("dialled").deadline_ms = Some(158_000);
        let mut call = call_with(LegState::Trying, leg);
        call::helpers::record_cancel_sent(&mut call, "b-1", None);
        assert_eq!(client_cancel(&seeds_for(&call, 157_000)), (false, Some(Vec::new())));
        assert_eq!(client_cancel(&seeds_for(&call, 159_000)), (provisional, Some(Vec::new())));
    }
}

/// A held CANCEL whose image does not read is rebuilt from the INVITE,
/// stating nothing more, and counted: the INVITE's seed stands, and the
/// record serves a copy of the call.
#[test]
fn an_unreadable_held_cancel_is_rebuilt() {
    let handle = b_handle(B_BRANCH, 1);
    let mut call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(handle)));
    call::helpers::record_cancel_sent(&mut call, "b-1", Some(b"not a CANCEL".to_vec()));
    let reads = ImageReads::default();
    assert_eq!(client_cancel(&seeds_reading(&call, 0, &reads)), (false, Some(Vec::new())));
    assert_eq!(reads.cancels_rebuilt(), 1, "the rebuilt CANCEL is counted");
    assert_eq!(crate::router::materialise::seed_images::unreadable_seed_image(&call, 0), None);
}

/// A held CANCEL whose image reads as another request is no CANCEL: it is
/// rebuilt from the INVITE and counted, as one that does not read.
#[test]
fn a_held_cancel_image_of_another_request_is_rebuilt() {
    let handle = b_handle(B_BRANCH, 1);
    let invite = handle.image.clone();
    let mut call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(handle)));
    call::helpers::record_cancel_sent(&mut call, "b-1", Some(invite));
    let reads = ImageReads::default();
    assert_eq!(client_cancel(&seeds_reading(&call, 0, &reads)), (false, Some(Vec::new())));
    assert_eq!(reads.cancels_rebuilt(), 1, "the rebuilt CANCEL is counted");
}
