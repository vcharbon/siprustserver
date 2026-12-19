//! A service's or a re-route's features folded into the call (`SetFeatures`,
//! `SetStatedHeaders`) are held to the entries by message kind that can
//! apply, the rest left out of the record and reported once.

use super::fixtures::*;
use super::*;
use b2bua_core::decision::default_platform_features;
use call::features::{KindStatement, StatedHeaders};
use call::header_update::HeaderUpdate;
use call::message_kind::{MessageKind, RequestKind, KINDS_MAX};

fn past_the_bound() -> StatedHeaders {
    let bye = || MessageKind::Request(RequestKind::Method("BYE".into()));
    let by_kind = (0..=KINDS_MAX)
        .map(|n| KindStatement {
            kind: bye(),
            toward: None,
            headers: [(format!("X-{n}"), HeaderUpdate::line("v"))].into(),
        })
        .collect();
    StatedHeaders { by_kind, ..StatedHeaders::default() }
}

fn skips(result: &HandlerResult) -> Vec<String> {
    result
        .effects
        .buffered
        .iter()
        .filter_map(|e| match e {
            BufferedObservabilityEffect::StatedTextSkipped { detail } => Some(detail.clone()),
            _ => None,
        })
        .collect()
}

fn held(result: &HandlerResult) -> usize {
    let stated = result.call.features.as_ref().and_then(|f| f.stated_headers.as_ref());
    stated.map_or(0, |s| s.by_kind.len())
}

#[test]
fn set_features_holds_the_kinds_to_the_bound() {
    let mut features = default_platform_features();
    features.stated_headers = Some(past_the_bound());
    let result = execute_on(&test_call(), &[RuleAction::SetFeatures { features }]);
    assert_eq!(held(&result), KINDS_MAX);
    assert_eq!(skips(&result).len(), 1, "{:?}", skips(&result));
}

#[test]
fn set_stated_headers_holds_the_kinds_to_the_bound() {
    let mut call = test_call();
    call.features = Some(Box::new(default_platform_features()));
    let headers = Some(past_the_bound());
    let result = execute_on(&call, &[RuleAction::SetStatedHeaders { headers }]);
    assert_eq!(held(&result), KINDS_MAX);
    assert_eq!(skips(&result).len(), 1, "{:?}", skips(&result));
}
