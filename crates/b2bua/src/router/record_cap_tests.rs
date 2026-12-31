//! The record-size cap at its bound (ADR-0057): a record of exactly the cap
//! lands and is read, one byte more trips, and the cap is off for a write
//! that is not a live call's and for a reaper verdict's turn.

use b2bua_sdk::event::CallEvent;
use call::{call_index_keys, Call, Dialog, DialogState, MsgpackCodec};
use sip_message::parser::custom::CustomParser;
use sip_message::SipParser;

use super::record_cap::hold;
use super::test_support::{invite, node_with, src};
use super::RouterCtx;
use crate::caps::Tripped;
use crate::config::{B2buaConfig, Cap};
use crate::initial_invite::build_initial_call;
use crate::store::CallTopology;

/// A call `w0` serves with `w1` as its backup, resident on `ctx`.
fn resident_call(ctx: &RouterCtx) -> Call {
    let call = build_initial_call(
        &invite("w0", "w1", "record-cap"),
        src(),
        &B2buaConfig { self_ordinal: "w0".into(), ..Default::default() },
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    ctx.state.remove(&call.call_ref);
    ctx.state.create(call.clone(), Some(CallTopology::new("w0", "w1", 1, 0)));
    call
}

/// The length of `call`'s encoded body.
fn body_bytes(call: &Call) -> u64 {
    MsgpackCodec::new().encoded_len(call).expect("the call encodes")
}

/// The length of `call`'s encoded body and of the index keys its write carries.
fn record_bytes(call: &Call) -> u64 {
    let keys: usize = call_index_keys(call).iter().map(String::len).sum();
    body_bytes(call) + u64::try_from(keys).expect("a length")
}

/// A reaper verdict on `call_ref`.
fn verdict(call_ref: &str) -> CallEvent {
    CallEvent::InternalEvent {
        call_ref: call_ref.into(),
        topic: crate::reaper_verdict::REAPER_TOPIC.into(),
        outcome: "fatal-error".into(),
        payload: serde_json::Value::Null,
        body: Vec::new(),
        incarnation: None,
    }
}

#[tokio::test(start_paused = true)]
async fn a_record_of_its_cap_lands_and_one_byte_more_trips() {
    let probe = node_with("w0", |_| {}).await;
    let bytes = record_bytes(&resident_call(probe.core.router_ctx()));

    let at = node_with("w0", |c| c.caps.record_bytes = bytes).await;
    let ctx = at.core.router_ctx();
    let call = resident_call(ctx);
    let measured = hold(ctx, &call, true, None).expect("a record of its cap lands");
    assert_eq!(measured.map(|m| m.bytes()), Some(bytes), "the body and its index keys");
    assert_eq!(at.metrics.cap_peak_of(Cap::RecordBytes), bytes);
    assert_eq!(at.metrics.cap_near_of(Cap::RecordBytes), 1, "past half its cap");

    let under = node_with("w0", |c| c.caps.record_bytes = bytes - 1).await;
    let ctx = under.core.router_ctx();
    let call = resident_call(ctx);
    let tripped = hold(ctx, &call, true, None).unwrap_err();
    assert_eq!(tripped, Tripped { cap: Cap::RecordBytes, verdict: false });
    assert_eq!(under.metrics.cap_peak_of(Cap::RecordBytes), 0, "a tripped record reads nothing");
}

#[tokio::test(start_paused = true)]
async fn the_cap_is_off_for_a_write_of_no_live_call_and_for_a_verdict_s_turn() {
    let node = node_with("w0", |c| c.caps.record_bytes = 1).await;
    let ctx = node.core.router_ctx();
    let call = resident_call(ctx);
    assert!(matches!(hold(ctx, &call, false, None), Ok(None)), "no live call's write");
    let verdict = verdict(&call.call_ref);
    assert!(matches!(hold(ctx, &call, true, Some(&verdict)), Ok(None)), "a verdict's turn");
    assert_eq!(node.metrics.cap_peak_of(Cap::RecordBytes), 0);
}

/// A record past its cap is measured up to the cap: one of 400 legs costs its
/// turn what one of 100 does.
#[tokio::test(start_paused = true)]
async fn a_record_past_its_cap_is_read_no_further() {
    let node = node_with("w0", |c| c.caps.record_bytes = 10_000).await;
    let ctx = node.core.router_ctx();
    let resident = resident_call(ctx);
    let cost = |legs: usize| {
        let mut call = resident.clone();
        call.b_legs = vec![call.a_leg.clone(); legs];
        insn_counter::least_of_three(|| {
            let tripped = hold(ctx, &call, true, None).unwrap_err();
            assert_eq!(tripped, Tripped { cap: Cap::RecordBytes, verdict: false });
        })
        .expect("a user-space instruction counter")
    };
    let (few, many) = (cost(100), cost(400));
    assert!(many <= few + few / 4, "{few} instructions past the cap by 100 legs, {many} by 400");
}

/// The keys a record is found by, which its replicated write carries beside
/// its body, count in the record-size cap: each names one dialog by the leg's
/// whole Call-ID, so many dialogs under a long one weigh in them alone.
#[tokio::test(start_paused = true)]
async fn the_index_keys_of_a_record_count_in_its_cap() {
    const DIALOGS: usize = 40;
    const CALL_ID: usize = 2_000;
    let probe = node_with("w0", |_| {}).await;
    let mut call = resident_call(probe.core.router_ctx());
    let mut leg = call.a_leg.clone();
    leg.call_id = "i".repeat(CALL_ID);
    for k in 0..DIALOGS {
        leg.dialogs.insert(Dialog::new("ours", format!("fork-{k}"), DialogState::Early, 1));
    }
    call.b_legs = vec![leg];
    let cap = body_bytes(&call) + 1_000;
    let node = node_with("w0", |c| c.caps.record_bytes = cap).await;
    let ctx = node.core.router_ctx();
    resident_call(ctx);
    let tripped = hold(ctx, &call, true, None).map(|m| m.map(|m| m.bytes()));
    assert_eq!(tripped, Err(Tripped { cap: Cap::RecordBytes, verdict: false }));
}

/// A 180 to an INVITE.
fn ringing() -> CallEvent {
    let raw = b"SIP/2.0 180 Ringing\r\n\
Via: SIP/2.0/UDP 192.0.2.2:5060;branch=z9hG4bK-dial\r\n\
From: <sip:5550100@192.0.2.2>;tag=ours\r\n\
To: <sip:5550100@192.0.2.20>;tag=fork\r\n\
Call-ID: dialled\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\r\n";
    let resp = CustomParser::new().parse(raw).expect("a readable 180");
    CallEvent::sip(resp, "192.0.2.20:5060".parse().expect("an address"))
}

/// The caller's BYE of `call`.
fn her_bye(call: &Call) -> CallEvent {
    let raw = super::test_support::caller_bye(call);
    CallEvent::sip(CustomParser::new().parse(&raw).expect("a readable BYE"), src())
}

/// On a call that was going away each write is held to twice the cap, whatever
/// its turn took, and strikes a call struck before; the turn that begins the
/// teardown, a BYE's and a verdict's are not held.
#[tokio::test(start_paused = true)]
async fn a_write_of_a_call_going_away_is_held_to_twice_the_cap_but_a_byes() {
    let probe = node_with("w0", |_| {}).await;
    let mut going = resident_call(probe.core.router_ctx());
    going.state = call::CallModelState::Terminating;
    let bytes = record_bytes(&going);
    let past = Err(Tripped { cap: Cap::RecordBytes, verdict: true });
    for (cap, held) in [(bytes.div_ceil(2), Ok(Some(bytes))), ((bytes - 1) / 2, past)] {
        let node = node_with("w0", |c| c.caps.record_bytes = cap).await;
        let ctx = node.core.router_ctx();
        resident_call(ctx);
        let read = |trigger: Option<&CallEvent>| {
            hold(ctx, &going, true, trigger).map(|m| m.map(|m| m.bytes()))
        };
        assert_eq!(read(Some(&ringing())), Ok(None), "the turn that begins the teardown");
        ctx.state.update(&ctx.state.held(&going.call_ref), going.clone());
        for trigger in [Some(&ringing()), None] {
            assert_eq!(read(trigger), held, "of a record of {bytes} under a cap of {cap}");
        }
        assert_eq!(read(Some(&her_bye(&going))), Ok(None), "a BYE's turn");
        assert_eq!(read(Some(&verdict(&going.call_ref))), Ok(None), "a verdict's turn");
    }
}
