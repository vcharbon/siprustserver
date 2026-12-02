//! The readers of a plan object's fields: what each key of an `X-Api-Call`
//! plan states, absent or unreadable keys stating nothing.

use std::collections::BTreeMap;

use super::super::{FailedPeerHeaders, RedirectContact, SipHeaderUpdates};

/// `{name: line | [lines] | null}` → [`SipHeaderUpdates`] (`null` = remove);
/// absent or not an object = no statement.
pub(super) fn parse_update_headers(v: Option<&serde_json::Value>) -> Option<SipHeaderUpdates> {
    v.filter(|x| x.is_object()).and_then(|x| serde_json::from_value(x.clone()).ok())
}

/// The optional `label` of a plan object: absent (or not a string) = none.
pub(super) fn parse_label(obj: &serde_json::Value) -> Option<String> {
    obj.get("label").and_then(|v| v.as_str()).map(str::to_string)
}

/// A plan object's `service_ext` map: absent = empty.
pub(super) fn parse_service_ext(obj: &serde_json::Value) -> BTreeMap<String, serde_json::Value> {
    obj.get("service_ext")
        .and_then(|v| v.as_object())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

/// `[{uri, q?, params?}]` → ordered redirect Contact list.
pub(super) fn parse_contacts(v: Option<&serde_json::Value>) -> Vec<RedirectContact> {
    v.and_then(|x| x.as_array())
        .map(|arr| arr.iter().filter_map(RedirectContact::from_json).collect())
        .unwrap_or_default()
}

/// A plan's status code or port, when it is a `u16`.
pub(super) fn status_code(v: &serde_json::Value) -> Option<u16> {
    v.as_u64().and_then(|n| u16::try_from(n).ok())
}

/// What a plan's reject carries of the failing peer: `failed_peer_headers`
/// `"withheld"` withholds its headers, anything else restates them.
pub(super) fn failed_peer_headers(obj: &serde_json::Value) -> FailedPeerHeaders {
    match obj.get("failed_peer_headers").and_then(|v| v.as_str()) {
        Some("withheld") => FailedPeerHeaders::Withheld,
        _ => FailedPeerHeaders::Restated,
    }
}
