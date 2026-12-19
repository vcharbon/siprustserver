//! The asserted identities (RFC 3325 §9): the names a privacy request over
//! the source's identity leaves behind on the message the relay mints.

use sip_message::generators::{
    asserts_identity, conceals_identity, relayable_from, IdentityPrivacy, RelayScope,
    ASSERTED_IDENTITY,
};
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

/// The lines of a request asking `privacy`, where some value, asserting
/// an identity.
fn asking(privacy: &[&str]) -> Vec<SipHeader> {
    let mut lines: Vec<SipHeader> = privacy.iter().map(|value| hdr("Privacy", value)).collect();
    lines.push(hdr("P-Asserted-Identity", "<sip:+15550111@192.0.2.1>"));
    lines
}

/// The predicate a party stating the asserted identity decides with is
/// the relay's: it conceals exactly where the relay leaves the assertion
/// behind, for each priv-value of RFC 3323 §4.2 and RFC 3325 §7, in either
/// separator and casing, and never where the element is not the privacy
/// service.
#[test]
fn the_exported_predicate_conceals_where_the_relay_leaves_the_assertion_behind() {
    let lines = |headers: &[SipHeader]| -> Vec<(String, String)> {
        headers.iter().map(|h| (h.name.as_str().to_owned(), h.value.as_str().to_owned())).collect()
    };
    let concealing: [&[&str]; 6] =
        [&["id"], &["ID"], &["header"], &["user"], &["none; id"], &["critical", "id"]];
    let open: [&[&str]; 5] = [&[], &["none"], &["critical"], &["session"], &["history"]];
    for (privacy, conceals) in
        concealing.iter().map(|p| (p, true)).chain(open.iter().map(|p| (p, false)))
    {
        let headers = asking(privacy);
        let held = lines(&headers);
        let pairs = held.iter().map(|(n, v)| (n.as_str(), v.as_str()));
        assert_eq!(
            conceals_identity(pairs.clone(), IdentityPrivacy::Conceal),
            conceals,
            "{privacy:?}"
        );
        assert!(!conceals_identity(pairs, IdentityPrivacy::Relay), "{privacy:?}");
        let relayed = relayable_from("P-Asserted-Identity", &headers, RelayScope::request());
        assert_eq!(relayed, !conceals, "{privacy:?}");
    }
    let names: Vec<&str> = ASSERTED_IDENTITY.iter().map(|name| name.as_wire_str()).collect();
    assert_eq!(names, ["P-Asserted-Identity", "P-Preferred-Identity", "Remote-Party-ID"]);
    assert!(names.iter().all(|name| asserts_identity(name)));
}
