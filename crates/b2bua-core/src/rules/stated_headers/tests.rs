use super::*;
use crate::effects::{HandlerEffects, OutboundTxnMode, Provenance};
use crate::test_call::{caller_of, invite, src};

fn lines(v: &[&str]) -> Vec<String> {
    v.iter().map(|l| l.to_string()).collect()
}

fn map(entries: &[(&str, HeaderUpdate)]) -> SipHeaderUpdates {
    entries.iter().map(|(n, u)| (n.to_string(), u.clone())).collect()
}

/// What `sets` change on a message carrying `carried` (name → lines):
/// `None` where nothing changes, else the names edited and their new lines.
fn edits(
    sets: &[SipHeaderUpdates],
    carried: &[(&str, &[&str])],
) -> Option<Vec<(String, Vec<String>)>> {
    let sets: Vec<&SipHeaderUpdates> = sets.iter().collect();
    let carried_of = |name: HeaderName| -> Vec<String> {
        carried
            .iter()
            .filter(|(n, _)| HeaderName::from(*n).matches(name.as_wire_str()))
            .flat_map(|(_, l)| lines(l))
            .collect()
    };
    restated(&sets, restatable, carried_of, Vec::new, None, &mut Vec::new())
}

/// A statement the wire cannot carry whole is skipped and handed back; the
/// message keeps the lines of that name it carried, and every other
/// statement applies.
#[test]
fn a_statement_with_a_line_break_or_a_non_token_name_is_skipped() {
    let set = map(&[
        ("X-A", HeaderUpdate::Set(lines(&["ok\r\nVia: SIP/2.0/UDP 192.0.2.66"]))),
        ("X/Bad", HeaderUpdate::Set(lines(&["v"]))),
        ("X-B", HeaderUpdate::Add(lines(&["fine", "a\0b"]))),
        ("X-C", HeaderUpdate::Set(lines(&["kept"]))),
    ]);
    let sets = [&set];
    let mut skipped = Vec::new();
    let carried_of = |name: HeaderName| -> Vec<String> {
        if name.matches("X-A") {
            lines(&["carried"])
        } else {
            Vec::new()
        }
    };
    let edited = restated(&sets, restatable, carried_of, Vec::new, None, &mut skipped);
    assert_eq!(edited, Some(vec![("X-C".to_string(), lines(&["kept"]))]));
    assert_eq!(skipped.len(), 3, "{skipped:?}");
}

/// A single-valued header (RFC 3261 §7.3.1) stated on two lines is skipped
/// and handed back, the line the message carried kept; a list header takes
/// every line stated.
#[test]
fn a_single_valued_header_stated_twice_is_skipped() {
    let set = map(&[
        ("Subject", HeaderUpdate::Set(lines(&["one", "two"]))),
        ("Organization", HeaderUpdate::Add(lines(&["a", "b"]))),
        ("X-Note", HeaderUpdate::Set(lines(&["one", "two"]))),
    ]);
    let sets = [&set];
    let mut skipped = Vec::new();
    let carried_of = |name: HeaderName| -> Vec<String> {
        if name.matches("Subject") {
            lines(&["carried"])
        } else {
            Vec::new()
        }
    };
    let edited = restated(&sets, restatable, carried_of, Vec::new, None, &mut skipped);
    assert_eq!(edited, Some(vec![("X-Note".to_string(), lines(&["one", "two"]))]));
    assert_eq!(skipped.len(), 2, "{skipped:?}");
}

/// A draft recording the edits it receives, by name.
impl Draft for Vec<(String, Vec<String>)> {
    fn remove_all(mut self, name: &HeaderName) -> Self {
        self.push((name.as_wire_str().to_string(), vec![]));
        self
    }
    fn push_line(mut self, _name: HeaderName, line: String) -> Self {
        if let Some(last) = self.last_mut() {
            last.1.push(line);
        }
        self
    }
}

#[test]
fn a_set_replaces_every_line_and_is_idempotent() {
    let set = map(&[("X-A", HeaderUpdate::Set(lines(&["1", "2"])))]);
    assert_eq!(
        edits(std::slice::from_ref(&set), &[("x-a", &["old"])]),
        Some(vec![("X-A".to_string(), lines(&["1", "2"]))])
    );
    assert_eq!(edits(std::slice::from_ref(&set), &[("X-A", &["1", "2"])]), None);
    assert_eq!(
        edits(&[set], &[("X-A", &["2", "1"])]),
        Some(vec![("X-A".to_string(), lines(&["1", "2"]))]),
        "line order is the statement"
    );
}

#[test]
fn a_removal_takes_every_line_off_and_leaves_a_message_without_one() {
    for removal in [HeaderUpdate::Remove, HeaderUpdate::Set(vec![])] {
        let set = map(&[("X-A", removal)]);
        assert_eq!(
            edits(std::slice::from_ref(&set), &[("X-A", &["a", "b"])]),
            Some(vec![("X-A".to_string(), vec![])])
        );
        assert_eq!(edits(&[set], &[]), None);
    }
}

#[test]
fn an_add_rides_only_a_message_carrying_none() {
    let set = map(&[("X-A", HeaderUpdate::Add(lines(&["add"])))]);
    assert_eq!(
        edits(std::slice::from_ref(&set), &[]),
        Some(vec![("X-A".to_string(), lines(&["add"]))])
    );
    assert_eq!(edits(&[set], &[("x-a", &["own"])]), None, "the carried line stands");
    assert_eq!(edits(&[map(&[("X-A", HeaderUpdate::Add(vec![]))])], &[]), None);
}

#[test]
fn a_header_bound_to_the_stack_or_the_transaction_is_never_restated() {
    for name in ["Via", "Contact", "CSeq", "Require", "RSeq", "Content-Type", "Supported"] {
        assert_eq!(edits(&[map(&[(name, HeaderUpdate::line("x"))])], &[]), None, "{name}");
    }
}

#[test]
fn the_wider_set_applies_first_and_the_narrower_against_its_result() {
    let every = map(&[
        ("X-A", HeaderUpdate::line("every")),
        ("X-B", HeaderUpdate::Remove),
        ("X-C", HeaderUpdate::Add(lines(&["every"]))),
    ]);
    let narrow = map(&[
        ("x-a", HeaderUpdate::line("narrow")),
        ("x-b", HeaderUpdate::Add(lines(&["narrow"]))),
        ("x-c", HeaderUpdate::Remove),
    ]);
    let got = edits(&[every, narrow], &[("X-B", &["carried"])]).unwrap();
    assert_eq!(
        got,
        vec![("X-A".to_string(), lines(&["narrow"])), ("X-B".to_string(), lines(&["narrow"])),],
        "X-C: added by the wider set, removed by the narrower — left as carried"
    );
}

/// A message retained before the turn's end and changed by the end-of-turn
/// stamp — its set replaced later in the turn — is retained as it leaves.
#[test]
fn the_end_of_turn_stamp_rebinds_a_retained_copy_of_what_it_changes() {
    let config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let mut call =
        crate::initial_invite::build_initial_call(&invite("stamp"), src(), &config, &mut ids, 0);
    let a_invite = caller_of(&call);
    let ack = a_invite.clone();
    let (emission, _) = call::RetainedEmission::paced(
        ack.image().to_vec(),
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
    let mut stated = StatedHeaders::default();
    stated.every_message.insert("X-Late".into(), HeaderUpdate::line("late"));
    let mut features = crate::decision::default_platform_features();
    features.stated_headers = Some(stated);
    call.features = Some(Box::new(features));
    let mut fx = HandlerEffects::new();
    fx.outbound.push(OutboundSipEffect {
        body: OutboundBody::Request(ack),
        mode: OutboundTxnMode::Raw,
        destination: ("192.0.2.1".into(), 5060),
        label: "retained".into(),
        leg_id: Some("a".into()),
        provenance: Provenance::Authored,
        from_leg: None,
    });
    let result = stamp_outbound(HandlerResult { call, effects: fx }, &FirstIngressBound::DEFAULT);
    let OutboundBody::Request(sent) = &result.effects.outbound[0].body else { unreachable!() };
    assert_eq!(sent.raw(HeaderName::from("X-Late")).collect::<Vec<_>>(), ["late"]);
    let Some(call::Ladder::Repeating(retained)) =
        result.call.provisionals[0].shown.as_ref().map(|s| &s.ladder)
    else {
        panic!("the ladder repeats");
    };
    assert_eq!(retained.wire().0, sent.image().as_ref(), "the retained copy is what left");
}

/// The launched INVITE the end-of-turn stamp changes is the one the leg's
/// client-transaction handle holds: a restored record seeds the client INVITE
/// from that handle, and a retransmission of a request is the request it
/// repeats (RFC 3261 §17.1.1.2).
#[test]
fn the_end_of_turn_stamp_rebinds_the_launched_invites_handle() {
    let config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let mut call =
        crate::initial_invite::build_initial_call(&invite("handle"), src(), &config, &mut ids, 0);
    let a_invite = caller_of(&call);
    let (leg, effect) = crate::rules::relay::build_b_leg(
        crate::rules::relay::CallMarks::of(&call, crate::owners::Owners::none()),
        "b-1",
        &a_invite,
        ("192.0.2.9".into(), 5060),
        None,
        None,
        None,
        &config,
        &mut ids,
        None,
        &[],
        &sip_message::generators::CapabilitySet::default(),
        None,
        &[],
        &[],
        None,
        true,
        0,
        &mut Vec::new(),
    )
    .expect("the leg is built");
    call.b_legs.push(leg);
    let mut stated = StatedHeaders::default();
    stated.every_message.insert("X-Stamp".into(), HeaderUpdate::line("s"));
    let mut features = crate::decision::default_platform_features();
    features.stated_headers = Some(stated);
    call.features = Some(Box::new(features));
    let mut fx = HandlerEffects::new();
    fx.outbound.push(effect);
    let result = stamp_outbound(HandlerResult { call, effects: fx }, &FirstIngressBound::DEFAULT);
    let OutboundBody::Request(sent) = &result.effects.outbound[0].body else { unreachable!() };
    assert_eq!(sent.raw(HeaderName::from("X-Stamp")).collect::<Vec<_>>(), ["s"]);
    let leg = &result.call.b_legs[0];
    let held = leg.dialled_sent().expect("the INVITE's record");
    assert_eq!(held.image, sent.image().to_vec(), "the record holds what left");
    for d in &leg.dialogs {
        if let Some(h) = d.sent_invite.as_ref().and_then(|r| r.sent.as_ref()) {
            assert_eq!(h.image, sent.image().to_vec());
        }
    }
}

/// A leg's own set stays with the call once the leg has ended: an ended
/// leg may still owe messages (a 200 crossing its CANCEL, a BYE's answer).
#[test]
fn an_ended_legs_own_set_stays_with_the_call() {
    let config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let mut call =
        crate::initial_invite::build_initial_call(&invite("prune"), src(), &config, &mut ids, 0);
    let a_invite = caller_of(&call);
    let (mut leg, effect) = crate::rules::relay::build_b_leg(
        crate::rules::relay::CallMarks::of(&call, crate::owners::Owners::none()),
        "b-1",
        &a_invite,
        ("192.0.2.9".into(), 5060),
        None,
        None,
        None,
        &config,
        &mut ids,
        None,
        &[],
        &sip_message::generators::CapabilitySet::default(),
        None,
        &[],
        &[],
        None,
        true,
        0,
        &mut Vec::new(),
    )
    .expect("the leg is built");
    call::testkit::stage_leg(&mut leg, call::LegState::Terminated);
    call.b_legs.push(leg);
    let mut stated = StatedHeaders::default();
    let mut own = StatedHeaders::default();
    own.every_message.insert("X-Own".into(), HeaderUpdate::line("leg"));
    stated.legs.insert("b-1".into(), own);
    stated.every_message.insert("X-Call".into(), HeaderUpdate::line("call"));
    let mut features = crate::decision::default_platform_features();
    features.stated_headers = Some(stated);
    call.features = Some(Box::new(features));
    let mut fx = HandlerEffects::new();
    fx.outbound.push(effect);
    let result = stamp_outbound(HandlerResult { call, effects: fx }, &FirstIngressBound::DEFAULT);
    let OutboundBody::Request(sent) = &result.effects.outbound[0].body else { unreachable!() };
    assert_eq!(sent.raw(HeaderName::from("X-Own")).collect::<Vec<_>>(), ["leg"]);
    let left = result.call.features.unwrap().stated_headers.unwrap();
    assert_eq!(left.legs.len(), 1, "the ended leg's set stays: {left:?}");
    assert_eq!(left.every_message.len(), 1, "the call's set stays");
}

/// The charging arm reads the set of the leg it mints for: a leg whose own
/// set states the vector mints none, whatever the call's set says, and one
/// whose own set says nothing of it mints, whatever the call's set says.
#[test]
fn the_charging_arm_reads_the_legs_own_set() {
    let config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let mut call =
        crate::initial_invite::build_initial_call(&invite("arm"), src(), &config, &mut ids, 0);
    let mut stated = StatedHeaders::default();
    stated.every_message.insert("P-Charging-Vector".into(), HeaderUpdate::line("call"));
    let mut silent = StatedHeaders::default();
    silent.every_message.insert("X-Other".into(), HeaderUpdate::line("x"));
    stated.legs.insert("b-1".into(), silent);
    let mut stating = StatedHeaders::default();
    stating.every_message.insert("P-Charging-Vector".into(), HeaderUpdate::Add(vec!["t".into()]));
    stated.legs.insert("b-2".into(), stating);
    let mut features = crate::decision::default_platform_features();
    features.charging_vector = Some(call::features::ChargingVectorFeature::default());
    features.stated_headers = Some(stated.clone());
    call.features = Some(Box::new(features));
    assert!(crate::rules::charging::minting_arm(&call, "b-1", None).is_some());
    assert!(crate::rules::charging::minting_arm(&call, "b-2", None).is_none());
    assert!(crate::rules::charging::minting_arm(&call, "b-3", None).is_none(), "the call's");
}

/// A stated `Reason` on a final to the caller's initial INVITE: a 5xx the stack
/// authors carries none it does not state itself, whichever path minted it; a
/// final stating its own keeps it; a 4xx of the stack's and a peer's relayed
/// final take the statement. The route's other statements ride them all.
#[test]
fn a_stated_reason_never_rides_a_5xx_the_stack_authors() {
    use sip_message::generators::{generate_response, GenerateResponseOpts};
    use sip_message::SipHeader;

    let config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let mut call =
        crate::initial_invite::build_initial_call(&invite("reason"), src(), &config, &mut ids, 0);
    let a_invite = caller_of(&call);
    let mut stated = StatedHeaders::default();
    stated.originator_finals.insert("Reason".into(), HeaderUpdate::line("stated"));
    stated.originator_finals.insert("X-Final".into(), HeaderUpdate::line("stated"));
    let mut features = crate::decision::default_platform_features();
    features.stated_headers = Some(stated);
    call.features = Some(Box::new(features));

    let cases: [(u16, Provenance, Option<&str>, &[&str]); 6] = [
        (503, Provenance::Authored, None, &[]),
        (503, Provenance::Authored, Some("own"), &["own"]),
        (503, Provenance::Relayed, None, &["stated"]),
        (486, Provenance::Authored, None, &["stated"]),
        (486, Provenance::Authored, Some("own"), &["own"]),
        (486, Provenance::Relayed, Some("peer"), &["stated"]),
    ];
    for (status, provenance, own, expected) in cases {
        let opts = GenerateResponseOpts {
            to_tag: Some("a-tag".into()),
            extra_headers: own
                .map(|line| SipHeader { name: "Reason".to_string().into(), value: line.into() })
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let resp = generate_response(&a_invite, status, "Final", &opts).unwrap();
        let mut fx = HandlerEffects::new();
        fx.outbound.push(OutboundSipEffect {
            body: OutboundBody::Response(resp),
            mode: OutboundTxnMode::ServerResponse,
            destination: ("192.0.2.1".into(), 5060),
            label: "final".into(),
            leg_id: Some("a".into()),
            provenance,
            from_leg: None,
        });
        let result = stamp_outbound(
            HandlerResult { call: call.clone(), effects: fx },
            &FirstIngressBound::DEFAULT,
        );
        let OutboundBody::Response(sent) = &result.effects.outbound[0].body else { unreachable!() };
        let case = format!("{status} {provenance:?} own {own:?}");
        assert_eq!(sent.raw(HeaderName::Reason).collect::<Vec<_>>(), expected, "{case}");
        assert_eq!(sent.raw(HeaderName::from("X-Final")).collect::<Vec<_>>(), ["stated"], "{case}");
    }
}

/// The leg minted under `config` with the add `X-Added: 1`, or the refusal
/// of the leg.
fn minted_with_an_add(
    config: &crate::config::B2buaConfig,
) -> Result<SipRequest, crate::rules::relay::UnreadableAddress> {
    let mut ids = sip_ids::TurnIds::fixed(1);
    let call = crate::initial_invite::build_initial_call(
        &invite("head-bound"),
        src(),
        config,
        &mut ids,
        0,
    );
    let a_invite = caller_of(&call);
    let (mut leg, mut effect) = crate::rules::relay::build_b_leg(
        crate::rules::relay::CallMarks::of(&call, crate::owners::Owners::none()),
        "b-1",
        &a_invite,
        ("192.0.2.9".into(), 5060),
        None,
        None,
        None,
        config,
        &mut ids,
        None,
        &[],
        &sip_message::generators::CapabilitySet::default(),
        None,
        &[],
        &[],
        None,
        true,
        0,
        &mut Vec::new(),
    )
    .expect("the leg is built");
    let adds = vec![("X-Added".to_string(), lines(&["1"]))];
    add_to_minted(&mut leg, &mut effect, &adds, config)?;
    let OutboundBody::Request(sent) = effect.body else { unreachable!() };
    Ok(sent)
}

/// An add rides an INVITE whose head it keeps at the bound on the lines
/// of a head its next hop reads it under (ADR-0001); one that would take
/// the head past refuses the leg, never dialled with the add left out.
#[test]
fn an_add_past_the_head_bound_refuses_the_leg() {
    let mut config = crate::config::B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let unbound = minted_with_an_add(&config).expect("within the default bound");
    let image = String::from_utf8_lossy(unbound.image()).into_owned();
    let head = image.split("\r\n\r\n").next().map_or(0, |head| head.split("\r\n").count());
    config.parser_limits.first_ingress.header_lines = head;
    let at_bound = minted_with_an_add(&config).expect("at the bound");
    assert_eq!(at_bound.raw(HeaderName::from("X-Added")).collect::<Vec<_>>(), ["1"]);
    config.parser_limits.first_ingress.header_lines = head - 1;
    let refused = minted_with_an_add(&config).err().map(|refusal| (refusal.field, refusal.past));
    assert_eq!(refused, Some(("invite", Some(crate::rules::relay::PastBound::HeadLines))));
}
