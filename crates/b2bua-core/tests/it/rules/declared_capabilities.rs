//! Declared capability advertisement: call model → wire.

use super::fixtures::*;
use super::*;

/// A call declaring a narrow set toward the originated leg and the full set
/// toward the originator (`advertise_capabilities`).
fn call_declaring_asymmetric_capabilities() -> call::Call {
    let mut call = test_call();
    let mut features = b2bua_core::decision::default_platform_features();
    features.advertise_capabilities = Some(call::features::AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: Some(call::features::AdvertisedCapabilities {
            allow: Some(["INVITE", "ACK", "CANCEL", "BYE"].iter().map(|s| s.to_string()).collect()),
            supported: Some(vec!["timer".to_string()]),
            accept: None,
        }),
        by_kind: Vec::new(),
    });
    call.features = Some(Box::new(features));
    call
}

/// The declared set reaches the originated leg's wire header, resolved off the
/// call's own feature activations — the model→mint-point→wire chain.
#[test]
fn a_declared_capability_set_reaches_the_originated_leg_wire_header() {
    let call = call_declaring_asymmetric_capabilities();
    let a_invite = crate::caller_of(&call);
    let (_leg, effect) = b2bua_core::rules::relay::build_b_leg(
        b2bua_core::rules::relay::CallMarks::of(&call, b2bua_core::owners::Owners::none()),
        "b-1",
        &a_invite,
        ("10.0.0.2".to_string(), 5070),
        None,
        None,
        None,
        &B2buaConfig::default(),
        &mut scope(11).ids,
        None,
        &[],
        &b2bua_core::rules::capabilities::for_leg(
            &call,
            "b-1",
            b2bua_core::rules::capabilities::DIALLED_INVITE,
        ),
        None, // no charging vector
        &[],
        &[], // no withheld option tags
        None,
        true,
        0,
        &mut Vec::new(),
    )
    .expect("no identity rewrites, so nothing to refuse");
    let invite = match effect.body {
        b2bua_core::effects::OutboundBody::Request(r) => r,
        b2bua_core::effects::OutboundBody::Response(_)
        | b2bua_core::effects::OutboundBody::Datagram(_) => {
            panic!("b-leg effect must carry a request")
        }
    };
    let allow = invite.raw_text(HeaderName::Allow).next().map(|v| v.as_str().to_string());
    let supported = invite.raw_text(HeaderName::Supported).next().map(|v| v.as_str().to_string());
    assert_eq!(allow.as_deref(), Some("INVITE, ACK, CANCEL, BYE"));
    assert_eq!(supported.as_deref(), Some("timer"));
}

/// The undeclared face states nothing of its own, so one declaration cannot
/// reach the other side of the bridge.
#[test]
fn the_undeclared_face_of_a_declaring_call_states_nothing() {
    let call = call_declaring_asymmetric_capabilities();
    use b2bua_core::rules::capabilities::{self, Face};
    assert_eq!(
        capabilities::declared(
            &call,
            Face::Originator,
            b2bua_core::rules::capabilities::DIALLED_INVITE
        ),
        None,
        "nothing declared here"
    );
    assert_eq!(
        capabilities::for_leg(&call, "a", b2bua_core::rules::capabilities::DIALLED_INVITE),
        CapabilitySet::silent()
    );
    assert!(capabilities::declared(
        &call,
        Face::Originated,
        b2bua_core::rules::capabilities::DIALLED_INVITE
    )
    .is_some());
    assert_ne!(
        capabilities::for_leg(&call, "b-1", b2bua_core::rules::capabilities::DIALLED_INVITE),
        CapabilitySet::silent()
    );
}

/// A callee's `486` to the INVITE `b-1` dialled, from tag `bobtag`, stating
/// its own `Supported`.
fn busy_from_b1() -> CallEvent {
    let raw = "SIP/2.0 486 Busy Here\r\n\
Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bKb\r\n\
From: <sip:svc@10.0.0.9:5060>;tag=svc\r\n\
To: <sip:bob@10.0.0.2:5070>;tag=bobtag\r\n\
Call-ID: bcid@x\r\n\
CSeq: 1 INVITE\r\n\
Supported: gruu\r\n\
Content-Length: 0\r\n\r\n";
    let resp = match CustomParser::new().parse(raw.as_bytes()).unwrap() {
        SipMessage::Response(r) => r,
        _ => panic!("expected a response"),
    };
    CallEvent::sip(SipMessage::Response(resp), "10.0.0.2:5070".parse().unwrap())
}

/// A final a transform turns into a 2xx leaves on the caller's INVITE
/// transaction outside the per-fork seam, and states the advertisement the
/// call declares for the 2xx answering the dialog-creating INVITE.
#[test]
fn a_final_turned_2xx_states_the_kind_declared_for_the_answer() {
    use call::features::{AdvertisedCapabilities, KindAdvertisement};
    use call::message_kind::{Face, MessageKind, RequestKind, Statuses};
    let mut call = test_call();
    call::helpers::add_b_leg(&mut call, b_leg_pending());
    let mut features = b2bua_core::decision::default_platform_features();
    features.advertise_capabilities = Some(call::features::AdvertiseCapabilitiesFeature {
        toward_originator: None,
        toward_originated: None,
        by_kind: vec![KindAdvertisement {
            kind: MessageKind::Response {
                to: RequestKind::DialogCreatingInvite,
                statuses: Statuses::Class(2),
            },
            toward: Face::Originator,
            set: AdvertisedCapabilities {
                allow: None,
                supported: Some(vec!["path".into()]),
                accept: None,
            },
        }],
    });
    call.features = Some(Box::new(features));
    let transform = b2bua_sdk::model::MessageTransform {
        status: Some(200),
        reason: Some("OK".into()),
        ..Default::default()
    };
    let result = execute_from_b1(&call, &busy_from_b1(), &[RuleAction::RelayToPeer { transform }]);
    let answer = result
        .effects
        .outbound
        .iter()
        .find_map(|e| match &e.body {
            b2bua_core::effects::OutboundBody::Response(r) if e.leg_id.as_deref() == Some("a") => {
                Some(r.clone())
            }
            _ => None,
        })
        .expect("the 2xx leaves toward the caller");
    assert_eq!(answer.status(), 200);
    let supported: Vec<String> =
        answer.raw_text(HeaderName::Supported).map(|v| v.as_str().to_string()).collect();
    assert_eq!(supported, ["path"], "the kind's half in place of the callee's line");
}

/// A call that declares nothing states no set of its own on either face.
#[test]
fn an_undeclared_call_states_nothing_on_every_face() {
    let call = test_call();
    assert_eq!(
        b2bua_core::rules::capabilities::for_leg(
            &call,
            "a",
            b2bua_core::rules::capabilities::DIALLED_INVITE
        ),
        CapabilitySet::silent()
    );
    assert_eq!(
        b2bua_core::rules::capabilities::for_leg(
            &call,
            "b-1",
            b2bua_core::rules::capabilities::DIALLED_INVITE
        ),
        CapabilitySet::silent()
    );
}
