//! The RFC 6086 fields of a datagram: the Info Package an `INFO` names and
//! the set a `Recv-Info` states, each package by its name alone.

use crate::info_package::{INFO_PACKAGE, RECV_INFO};

use super::list_values;

/// The name of a package value: its leading token, past any parameters
/// (RFC 6086 §9.2, `Info-package-type`), lowercased: package names compare
/// as tokens do (RFC 3261 §7.3.1).
fn package_name(value: &str) -> String {
    value.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
}

/// The package the `Info-Package` row names (RFC 6086 §7.2); `None` where the
/// message states none (a legacy `INFO`, §4.2.1) or its first value is empty.
pub fn info_package(raw: &[u8]) -> Option<String> {
    list_values(raw, INFO_PACKAGE).first().map(|v| package_name(v)).filter(|p| !p.is_empty())
}

/// The packages the `Recv-Info` rows state (RFC 6086 §7.3), every row read:
/// `None` where the message states no `Recv-Info`, an empty set where its rows
/// name none (§5.2.2: willing to receive no package).
pub fn recv_info(raw: &[u8]) -> Option<Vec<String>> {
    if !super::has_header(raw, RECV_INFO) {
        return None;
    }
    let names = list_values(raw, RECV_INFO).into_iter().map(|v| package_name(&v));
    Some(names.filter(|p| !p.is_empty()).collect())
}
