//! A call whose decision states no session timer of the stack's own is
//! written as `unstated_session_timers/records.hex` holds it, byte for byte:
//! the option costs the record nothing where it is off.

use crate::common::representative_call;
use call::features::{
    AdvertiseCapabilitiesFeature, AdvertisedCapabilities, ChargingVectorFeature, Crossing,
    MediaBeforeAnswer, MediaInterfaces, MediaSource, MediaSources, ReferFeature,
};
use call::model::{AttemptId, CameElsewhere};
use call::{
    Call, CallBodyCodec, LegKind, LegPeer, MsgpackCodec, SipHeader, TimerEntry, TimerKey, TimerType,
};

/// The records, one a line: the name [`calls`] gives the call, its record in
/// hex.
const RECORDS: &str = include_str!("unstated_session_timers/records.hex");

/// Every call of the records, under its name.
fn calls() -> [(&'static str, Call); 4] {
    [
        ("minimal", minimal()),
        ("full", full()),
        ("confirmed", confirmed()),
        ("mid-reinvite", representative_call()),
    ]
}

/// The caller's leg alone, nothing optional stated.
fn minimal() -> Call {
    let mut call = representative_call();
    call.b_legs.clear();
    call.active_peer = None;
    call.callback_context = None;
    call.billing_context = None;
    call.timers.clear();
    call.features = None;
    call.active_rules = None;
    call.ext = None;
    call.reroute = None;
    call.subscriptions.clear();
    call.snoozes.clear();
    call.caller_peer = None;
    call
}

/// Every feature stated, and on the callee's leg every optional field.
fn full() -> Call {
    let mut call = representative_call();
    let features = call.features.as_mut().expect("the representative call has features");
    features.refer = Some(ReferFeature { max_chain_depth: Some(2) });
    features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: Some(AdvertisedCapabilities {
            allow: Some(vec!["INVITE".into(), "UPDATE".into()]),
            supported: Some(vec!["timer".into()]),
            accept: Some(vec!["application/sdp".into()]),
        }),
        ..Default::default()
    });
    features.charging_vector = Some(ChargingVectorFeature {
        generated_at: Some("192.0.2.1".into()),
        in_dialog_invites: true,
    });
    features.withhold_option_tags = Some(vec!["100rel".into()]);
    features.media_sources =
        Some(MediaSources { caller: MediaSource::Learned, callee: MediaSource::Stated });
    features.media_before_answer =
        Some(MediaBeforeAnswer { from_caller: Crossing::Withheld, from_callee: Crossing::Allowed });
    features.media_interfaces =
        Some(MediaInterfaces { caller: Some("inner".into()), callee: Some("outer".into()) });
    let callee = call.b_legs.first_mut().expect("the representative call has a callee");
    callee.kind = Some(LegKind::Destination);
    callee.adopted = Some(true);
    callee.attempt = Some(AttemptId(0));
    callee.in_session_timer = Some(false);
    callee.ext = Some([("svc".to_string(), serde_json::json!({ "step": 1 }))].into());
    callee.home = Some("north".into());
    callee.peer = Some(Box::new(LegPeer {
        name: "carrier.example.com".into(),
        last_at: Some("192.0.2.20:5061".parse().expect("an address")),
    }));
    callee.zone = Some("outside".into());
    callee.came_elsewhere =
        vec![CameElsewhere { branch: "z9hG4bK-elsewhere".into(), home: Some("south".into()) }];
    call
}

/// Two confirmed legs with nothing open between them, their parties' own
/// session timer relayed, the probe and the cap armed.
fn confirmed() -> Call {
    let mut call = representative_call();
    call.reroute = None;
    call.snoozes.clear();
    let timer = |key, generation| TimerEntry { key, generation, fire_at: 1_779_440_345_000 };
    call.timers = vec![
        timer(TimerKey::call(TimerType::GlobalDuration), 2),
        timer(TimerKey::call(TimerType::Keepalive), 3),
    ];
    for (name, value) in [("Supported", "timer"), ("Session-Expires", "1800;refresher=uac")] {
        call.a_leg_invite.headers.push(SipHeader { name: name.into(), value: value.into() });
    }
    let callee = call.b_legs.first_mut().expect("the representative call has a callee");
    callee.in_session_timer = Some(true);
    for leg in std::iter::once(&mut call.a_leg).chain(&mut call.b_legs) {
        let dialog = leg.dialogs.confirmed_mut().expect("a confirmed dialog");
        dialog.requests.clear();
        dialog.sent_invite = None;
        dialog.answered_invite = None;
    }
    call
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(hexed: &str) -> Vec<u8> {
    let pair = |at: usize| u8::from_str_radix(&hexed[at..at + 2], 16).expect("hex");
    (0..hexed.len()).step_by(2).map(pair).collect()
}

/// The records' names and values, in their order.
fn records() -> Vec<(&'static str, &'static str)> {
    let fields = |line: &'static str| line.split_once(' ').expect("a name and a record");
    RECORDS.lines().map(fields).collect()
}

/// Each call is written as its record, no byte more, less or other.
#[test]
fn a_call_stating_no_session_timer_writes_the_record_it_wrote_without_the_option() {
    let codec = MsgpackCodec::new();
    let written = calls().map(|(name, call)| (name, hex(&codec.encode(&call).expect("encodes"))));
    let written: Vec<_> = written.iter().map(|(name, hexed)| (*name, hexed.as_str())).collect();
    let lines = || written.iter().map(|(name, hexed)| format!("{name} {hexed}\n"));
    assert!(written == records(), "other records:\n{}", lines().collect::<String>());
}

/// Each record reads as its call and is written again to itself.
#[test]
fn each_record_reads_as_its_call_and_is_written_again_to_itself() {
    let codec = MsgpackCodec::new();
    for ((name, call), (named, hexed)) in calls().into_iter().zip(records()) {
        assert_eq!(name, named);
        let bytes = unhex(hexed);
        let read = codec.decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(read, call, "{name}");
        assert!(codec.encode(&read).expect("encodes") == bytes, "{name}: other bytes");
    }
}
