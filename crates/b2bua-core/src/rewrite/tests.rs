use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::header::HeaderName;
use sip_message::SipHeader;

use super::*;
use crate::effects::{HandlerEffects, OutboundTxnMode};
use crate::test_call::{caller_of, invite, src};

pub(super) fn config_with(point: OutboundRewrite) -> B2buaConfig {
    B2buaConfig { self_ordinal: "w0".into(), outbound_rewrite: Some(point), ..Default::default() }
}

pub(super) fn call_of(config: &B2buaConfig, cid: &str) -> Call {
    let mut ids = sip_ids::TurnIds::fixed(1);
    crate::initial_invite::build_initial_call(&invite(cid), src(), config, &mut ids, 0)
}

pub(super) fn effect(body: OutboundBody, provenance: Provenance) -> OutboundSipEffect {
    OutboundSipEffect {
        body,
        mode: OutboundTxnMode::ServerResponse,
        destination: ("192.0.2.1".into(), 5060),
        label: "test".into(),
        leg_id: Some("a".into()),
        provenance,
        from_leg: None,
    }
}

/// `status`, a final to the caller's INVITE of `call`, carrying `extra`.
pub(super) fn final_of(call: &Call, status: u16, extra: &[(&str, &str)]) -> SipResponse {
    let extra_headers = extra
        .iter()
        .map(|(n, v)| SipHeader { name: n.to_string().into(), value: v.to_string().into() })
        .collect();
    let opts =
        GenerateResponseOpts { to_tag: Some("a-tag".into()), extra_headers, ..Default::default() };
    generate_response(&caller_of(call), status, "Final", &opts).unwrap()
}

/// `call`'s turn sending `effects`, landed through the rewrite point alone.
pub(super) fn rewritten(
    call: Call,
    effects: Vec<OutboundSipEffect>,
    config: &B2buaConfig,
) -> HandlerResult {
    let mut fx = HandlerEffects::new();
    fx.outbound = effects;
    rewrite_outbound(HandlerResult { call, effects: fx }, config)
}

pub(super) fn response_of(result: &HandlerResult) -> &SipResponse {
    let OutboundBody::Response(resp) = &result.effects.outbound[0].body else { unreachable!() };
    resp
}

pub(super) fn request_of(result: &HandlerResult) -> &SipRequest {
    let OutboundBody::Request(req) = &result.effects.outbound[0].body else { unreachable!() };
    req
}

pub(super) fn lines_of(resp: &SipResponse, name: &str) -> Vec<String> {
    resp.raw(HeaderName::from(name)).map(str::to_string).collect()
}

pub(super) fn noted(result: &HandlerResult) -> Vec<Noted> {
    result
        .effects
        .buffered
        .iter()
        .filter_map(|e| match e {
            BufferedObservabilityEffect::RewriteNoted(n) => Some(*n),
            _ => None,
        })
        .collect()
}

/// Extra header lines a final carries, by name and value.
type Lines = &'static [(&'static str, &'static str)];

/// `X-Edited` set, then `name` set too.
fn setting(name: &'static str) -> impl Fn(&Outbound<'_>) -> Rewrite {
    move |_| Rewrite {
        edits: vec![Edit::set("X-Edited", vec!["yes".into()]), Edit::set(name, vec!["x".into()])],
        notes: vec!["seen"],
    }
}

fn setting_via(out: &Outbound<'_>) -> Rewrite {
    setting("Via")(out)
}

fn setting_supported(out: &Outbound<'_>) -> Rewrite {
    setting("Supported")(out)
}

fn setting_call_id(out: &Outbound<'_>) -> Rewrite {
    setting("Call-ID")(out)
}

/// An edit of a header the stack binds (`Via`, `Call-ID`) or a capability
/// advertised at the mint (`Supported`) leaves every edit of the message
/// out: it leaves as built, the point's notes and the discard noted.
#[test]
fn an_edit_of_a_header_no_built_message_takes_leaves_every_edit_out() {
    for point in [setting_via as OutboundRewrite, setting_supported, setting_call_id] {
        let config = config_with(point);
        let call = call_of(&config, "bound");
        let built = final_of(&call, 486, &[]);
        let result = rewritten(
            call,
            vec![effect(OutboundBody::Response(built.clone()), Provenance::Authored)],
            &config,
        );
        assert_eq!(response_of(&result).image(), built.image(), "the final leaves as built");
        let face = Face::Originator;
        assert_eq!(
            noted(&result),
            [Noted { face, note: "seen" }, Noted { face, note: DISCARDED }],
            "the point's note, then the discard"
        );
    }
}

/// The point writes `X-Reason-Taken` with what it is handed, and states a
/// `Reason`.
fn stating_reason(out: &Outbound<'_>) -> Rewrite {
    let taken = out.restating.reason_taken.to_string();
    Rewrite {
        edits: vec![
            Edit::set("X-Reason-Taken", vec![taken]),
            Edit::set("Reason", vec!["SIP;cause=480".into()]),
        ],
        notes: Vec::new(),
    }
}

/// A 5xx the stack authors for the caller's INVITE, or a final of its own
/// already stating its cause, takes no `Reason` (ADR-0022 X3): the point is
/// told so, and a `Reason` it states is discarded with every other edit. A
/// peer's relayed 5xx and the stack's own 4xx take one.
#[test]
fn a_final_that_keeps_its_own_cause_takes_no_reason_edit() {
    let config = config_with(stating_reason);
    let cases: [(u16, Provenance, Lines, bool); 4] = [
        (503, Provenance::Authored, &[], false),
        (486, Provenance::Authored, &[("Reason", "SIP;cause=486")], false),
        (503, Provenance::Relayed, &[], true),
        (486, Provenance::Authored, &[], true),
    ];
    for (status, provenance, extra, taken) in cases {
        let call = call_of(&config, "reason");
        let built = final_of(&call, status, extra);
        let result = rewritten(
            call,
            vec![effect(OutboundBody::Response(built.clone()), provenance)],
            &config,
        );
        let sent = response_of(&result);
        let case = format!("{status} {provenance:?} {extra:?}");
        if taken {
            assert_eq!(lines_of(sent, "X-Reason-Taken"), ["true"], "{case}");
            assert_eq!(lines_of(sent, "Reason"), ["SIP;cause=480"], "{case}");
        } else {
            assert_eq!(sent.image(), built.image(), "{case}: as built");
        }
    }
}

fn removing(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::remove("X-Old")], notes: Vec::new() }
}

/// A removal takes every line of the header off.
#[test]
fn a_removal_takes_every_line_of_its_header_off() {
    let config = config_with(removing);
    let call = call_of(&config, "removal");
    let built = final_of(&call, 486, &[("X-Old", "1"), ("X-Kept", "k"), ("X-Old", "2")]);
    let result =
        rewritten(call, vec![effect(OutboundBody::Response(built), Provenance::Relayed)], &config);
    let sent = response_of(&result);
    assert!(lines_of(sent, "X-Old").is_empty(), "every line removed");
    assert_eq!(lines_of(sent, "X-Kept"), ["k"]);
    assert!(noted(&result).is_empty(), "nothing noted");
}

fn breaking_a_line(_: &Outbound<'_>) -> Rewrite {
    Rewrite {
        edits: vec![
            Edit::set("X-Edited", vec!["yes".into()]),
            Edit::set("X-Broken", vec!["a\r\nVia: injected".into()]),
        ],
        notes: Vec::new(),
    }
}

fn twice_single_valued(_: &Outbound<'_>) -> Rewrite {
    Rewrite {
        edits: vec![
            Edit::set("X-Edited", vec!["yes".into()]),
            Edit::set("Subject", vec!["one".into(), "two".into()]),
        ],
        notes: Vec::new(),
    }
}

/// A line the wire cannot carry whole (ADR-0053), or a second line of a
/// single-valued header, leaves every edit out.
#[test]
fn a_line_the_wire_cannot_carry_whole_leaves_every_edit_out() {
    for point in [breaking_a_line as OutboundRewrite, twice_single_valued] {
        let config = config_with(point);
        let call = call_of(&config, "line");
        let built = final_of(&call, 486, &[]);
        let result = rewritten(
            call,
            vec![effect(OutboundBody::Response(built.clone()), Provenance::Relayed)],
            &config,
        );
        assert_eq!(response_of(&result).image(), built.image());
        assert_eq!(noted(&result), [Noted { face: Face::Originator, note: DISCARDED }]);
    }
}

fn adding_late(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Late", vec!["late".into()])], notes: Vec::new() }
}

/// A message retained before the landing pass and changed by the point is
/// retained as it leaves: a repeat of it is the message that left.
#[test]
fn a_retained_copy_of_a_message_the_point_changes_is_rebound() {
    let config = config_with(adding_late);
    let mut call = call_of(&config, "retained");
    let answer = final_of(&call, 200, &[]);
    let (emission, _) = call::RetainedEmission::paced(
        answer.image().to_vec(),
        ("192.0.2.1".into(), 5060),
        sip_retransmit::Class::Final2xx,
        call::Repeated::response("INVITE", 200),
    );
    call.provisionals.push(call::testkit::shown_provisional(
        "b-1",
        "u",
        1,
        1,
        "t",
        1,
        call::Ladder::Repeating(emission),
        call::ResponderAck::Pending,
    ));
    let result =
        rewritten(call, vec![effect(OutboundBody::Response(answer), Provenance::Relayed)], &config);
    let sent = response_of(&result);
    assert_eq!(lines_of(sent, "X-Late"), ["late"]);
    let Some(call::Ladder::Repeating(retained)) =
        result.call.provisionals[0].shown.as_ref().map(|s| &s.ladder)
    else {
        panic!("the ladder repeats");
    };
    assert_eq!(retained.wire().0, sent.image().as_ref(), "the retained copy is what left");
}

/// Pads a new request with exactly the lines it may still gain, and one
/// more where its Call-ID names `past`.
fn padding(out: &Outbound<'_>) -> Rewrite {
    let Some(left) = out.restating.lines_left else { return Rewrite::default() };
    let past = out
        .lines
        .iter()
        .any(|h| HeaderName::CallId.matches(&h.name) && h.value.to_string().contains("past"));
    let lines = (0..left + usize::from(past)).map(|n| n.to_string()).collect();
    Rewrite { edits: vec![Edit::set("X-Pad", lines)], notes: Vec::new() }
}

/// A new request may gain the head lines it is told are left under the
/// bound its next hop reads it under, and no more: one line past it leaves
/// every edit out.
#[test]
fn a_new_request_gains_no_more_head_lines_than_its_bound_leaves() {
    let config = config_with(padding);
    for (cid, applied) in [("within", true), ("past", false)] {
        let call = call_of(&config, cid);
        let req = caller_of(&call);
        let built = req.clone();
        let result =
            rewritten(call, vec![effect(OutboundBody::Request(req), Provenance::Relayed)], &config);
        let sent = request_of(&result);
        assert_eq!(sent.raw(HeaderName::from("X-Pad")).next().is_some(), applied, "{cid}");
        if !applied {
            assert_eq!(sent.image(), built.image(), "{cid}: as built");
        }
    }
}

fn marking(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Mark", vec!["m".into()])], notes: vec!["seen"] }
}

/// A `100 Trying`, a retained datagram's repeat and a message to a leg the
/// record does not hold are handed nothing and noted nothing.
#[test]
fn a_trying_a_repeat_and_a_message_to_no_leg_of_the_call_are_not_handed() {
    let config = config_with(marking);
    let call = call_of(&config, "skipped");
    let trying = final_of(&call, 100, &[]);
    let (emission, _) = call::RetainedEmission::paced(
        final_of(&call, 200, &[]).image().to_vec(),
        ("192.0.2.1".into(), 5060),
        sip_retransmit::Class::Final2xx,
        call::Repeated::response("INVITE", 200),
    );
    let mut elsewhere =
        effect(OutboundBody::Response(final_of(&call, 486, &[])), Provenance::Relayed);
    elsewhere.leg_id = Some("b-9".into());
    let effects = vec![
        effect(OutboundBody::Response(trying.clone()), Provenance::Authored),
        effect(OutboundBody::Datagram(emission), Provenance::Authored),
        elsewhere,
    ];
    let result = rewritten(call, effects, &config);
    assert_eq!(response_of(&result).image(), trying.image());
    let OutboundBody::Response(sent) = &result.effects.outbound[2].body else { unreachable!() };
    assert!(lines_of(sent, "X-Mark").is_empty());
    assert!(noted(&result).is_empty(), "nothing handed, nothing noted");
}

/// A request to a media leg, the dialling service's resource and no party,
/// is handed nothing and noted nothing.
#[test]
fn a_message_to_a_media_leg_is_not_handed() {
    let config = config_with(marking);
    let mut call = call_of(&config, "media");
    let mut media = call::testkit::dialled_leg("m-1", "mtag");
    media.kind = Some(LegKind::Media);
    call::helpers::add_b_leg(&mut call, media);
    let mut toward = effect(OutboundBody::Request(caller_of(&call)), Provenance::Authored);
    toward.leg_id = Some("m-1".into());
    let result = rewritten(call, vec![toward], &config);
    assert!(request_of(&result).raw(HeaderName::from("X-Mark")).next().is_none());
    assert!(noted(&result).is_empty(), "nothing handed, nothing noted");
}

/// Seventy lines of a kilobyte each: a final past the largest UDP payload.
fn swelling(_: &Outbound<'_>) -> Rewrite {
    let lines = (0..70).map(|n| format!("{n}{}", "x".repeat(1000))).collect();
    Rewrite { edits: vec![Edit::set("X-Swell", lines)], notes: Vec::new() }
}

/// A final the edits take past the largest UDP payload toward an IP literal
/// leaves as built; toward a host name it is judged where it is sent.
#[test]
fn an_edit_past_the_largest_udp_payload_toward_an_ip_literal_is_discarded() {
    let config = config_with(swelling);
    for (host, applied) in [("192.0.2.1", false), ("proxy.example.com", true)] {
        let call = call_of(&config, "swell");
        let built = final_of(&call, 486, &[]);
        let mut toward = effect(OutboundBody::Response(built.clone()), Provenance::Relayed);
        toward.destination = (host.into(), 5060);
        let result = rewritten(call, vec![toward], &config);
        let sent = response_of(&result);
        assert_eq!(sent.image() != built.image(), applied, "{host}");
        let discarded = noted(&result).iter().any(|n| n.note == DISCARDED);
        assert_eq!(discarded, !applied, "{host}");
    }
}

/// With no point, the turn's result is the one the pass was given.
#[test]
fn no_point_leaves_the_result_as_it_is() {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let call = call_of(&config, "none");
    let built = final_of(&call, 486, &[]);
    let result = rewritten(
        call,
        vec![effect(OutboundBody::Response(built.clone()), Provenance::Relayed)],
        &config,
    );
    assert_eq!(response_of(&result).image(), built.image());
    assert!(result.effects.buffered.is_empty(), "nothing noted");
}

fn marking_every_request(_: &Outbound<'_>) -> Rewrite {
    Rewrite { edits: vec![Edit::set("X-Mark", vec!["m".into()])], notes: Vec::new() }
}

/// A request a dialog's record holds as sent, changed by the point, is held
/// as it leaves: a client transaction rebuilt from the record repeats the
/// request that left (RFC 3261 §17.1.2.2).
#[test]
fn a_request_record_of_a_request_the_point_changes_is_rebound() {
    let config = config_with(marking_every_request);
    let mut call = call_of(&config, "record");
    let req = caller_of(&call);
    call::testkit::stage_leg(&mut call.a_leg, call::LegState::Confirmed);
    let sent = call::SentRequest {
        branch: "z9hG4bK-record".into(),
        image: req.image().to_vec(),
        destination: call::HostPort { host: "192.0.2.1".into(), port: 5060 },
    };
    let dialog = call.a_leg.dialogs.iter_mut().next().expect("the staged dialog");
    dialog.requests.push(call::testkit::own_invite(2, Some(sent)));
    let result =
        rewritten(call, vec![effect(OutboundBody::Request(req), Provenance::Authored)], &config);
    let left = request_of(&result);
    assert_eq!(left.raw(HeaderName::from("X-Mark")).collect::<Vec<_>>(), ["m"]);
    let dialog = result.call.a_leg.dialogs.iter().next().expect("the staged dialog");
    let held = dialog.requests[0].sent.as_ref().map(|s| s.image.as_slice());
    assert_eq!(held, Some(left.image().as_ref()), "the record holds what left");
}
