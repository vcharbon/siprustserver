use call::features::{KindStatement, StatedHeaders};
use call::header_update::HeaderUpdate;
use call::message_kind::{MessageKind, RequestKind};
use sip_message::generators::{generate_cancel, InviteClientTransactionHandle};

use super::*;
use crate::test_call::{invite, src};

const HERS: [&str; 2] = ["SIP;cause=487", "Q.850;cause=31"];

/// A call whose leg `b-1` of `kind` was cancelled, the CANCEL stating `reasons`.
fn cancelled(kind: LegKind, reasons: &[&str]) -> Call {
    let config = B2buaConfig::default();
    let mut ids = sip_ids::TurnIds::fixed(1);
    let original_invite = invite("crossed");
    let mut call =
        crate::initial_invite::build_initial_call(&original_invite, src(), &config, &mut ids, 0);
    let mut leg = call::testkit::dialled_leg("b-1", "ours");
    leg.kind = Some(kind);
    call::helpers::add_b_leg(&mut call, leg);
    let line = |value: &&str| SipHeader { name: "Reason".into(), value: (*value).into() };
    let reasons: Vec<SipHeader> = reasons.iter().map(line).collect();
    let cancel = generate_cancel(&InviteClientTransactionHandle { original_invite }, &reasons);
    let image = cancel.expect("a CANCEL").image().to_vec();
    call::helpers::record_cancel_sent(&mut call, "b-1", Some(image));
    call
}

fn of_own_cause() -> B2buaConfig {
    B2buaConfig { own_release_reason: Some("SIP;cause=200".into()), ..Default::default() }
}

/// The lines of the BYE on `b-1`, name and value.
fn stated(call: &Call, config: &B2buaConfig) -> Vec<(String, String)> {
    let lines = bye_lines(call, &call.b_legs[0], config);
    lines.iter().map(|line| (line.name.to_string(), line.value.to_string())).collect()
}

fn reasons(values: &[&str]) -> Vec<(String, String)> {
    values.iter().map(|value| ("Reason".to_string(), value.to_string())).collect()
}

/// RFC 3326 §2: every `Reason` line of the CANCEL, else the deployment's own; a media
/// leg is told none.
#[test]
fn the_bye_states_the_cancels_reasons_else_the_own_cause() {
    let own = of_own_cause();
    let destination = |reasons: &[&str]| cancelled(LegKind::Destination, reasons);
    assert_eq!(stated(&destination(&HERS), &own), reasons(&HERS));
    assert_eq!(stated(&destination(&[]), &own), reasons(&["SIP;cause=200"]));
    assert_eq!(stated(&destination(&[]), &B2buaConfig::default()), reasons(&[]));
    assert_eq!(stated(&cancelled(LegKind::Media, &HERS), &own), reasons(&[]));
}

/// The call's stated headers for every message and for a BYE apply to those lines, the
/// kind's last; those for another request do not, nor any toward a media leg, nor
/// any where a rewrite point is set, which is not handed that BYE (ADR-0078).
#[test]
fn the_calls_stated_headers_for_a_bye_apply() {
    let kind = |method: &str, name: &str, update: HeaderUpdate| KindStatement {
        kind: MessageKind::Request(RequestKind::Method(method.into())),
        toward: None,
        headers: [(name.into(), update)].into(),
    };
    let headers = StatedHeaders {
        every_message: [("X-Every".into(), HeaderUpdate::line("1"))].into(),
        by_kind: vec![
            kind("BYE", "reason", HeaderUpdate::line("SIP;cause=480")),
            kind("INFO", "X-Other", HeaderUpdate::line("1")),
        ],
        ..Default::default()
    };
    let mut features = crate::decision::default_platform_features();
    features.stated_headers = Some(headers);
    let line = |name: &str, value: &str| (name.to_string(), value.to_string());

    let mut call = cancelled(LegKind::Destination, &HERS);
    call.features = Some(Box::new(features.clone()));
    let mut lines = stated(&call, &of_own_cause());
    lines.sort();
    assert_eq!(lines, [line("Reason", "SIP;cause=480"), line("X-Every", "1")]);

    let point = B2buaConfig { outbound_rewrite: Some(|_| Default::default()), ..of_own_cause() };
    assert_eq!(stated(&call, &point), reasons(&HERS), "no line the point could have changed");

    let mut media = cancelled(LegKind::Media, &HERS);
    media.features = Some(Box::new(features));
    assert_eq!(stated(&media, &of_own_cause()), []);
}
