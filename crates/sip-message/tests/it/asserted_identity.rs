//! The asserted identities (RFC 3325 §9): the names a privacy request over
//! the source's identity leaves behind on the message the relay mints.

use sip_message::generators::{asserts_identity, relayable_from, RelayScope};
use sip_message::SipHeader;

/// The header `name: value`.
fn hdr(name: &str, value: &str) -> SipHeader {
    SipHeader { name: name.to_owned().into(), value: value.to_owned().into() }
}

/// The names a privacy request can leave behind are the asserted
/// identities, any casing, and no other header the source carried.
#[test]
fn the_asserted_identities_are_the_names_a_privacy_request_conceals() {
    let concealing = |name: &str| vec![hdr("Privacy", "id"), hdr(name, "<sip:1@op.example>")];
    for name in ["P-Asserted-Identity", "p-preferred-identity", "REMOTE-PARTY-ID"] {
        assert!(asserts_identity(name), "{name}");
        assert!(!relayable_from(name, &concealing(name), RelayScope::request()), "{name}");
    }
    for name in ["Privacy", "Referred-By", "P-Called-Party-ID", "X-Vendor-Thing"] {
        assert!(!asserts_identity(name), "{name}");
        assert!(relayable_from(name, &concealing(name), RelayScope::request()), "{name}");
    }
}
