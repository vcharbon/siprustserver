//! The address headers by name: for a caller that holds a header's name and
//! not its kind (a configuration that names headers), whether the header's
//! value is a name-addr, what its grammar admits, and the header's own reader.

use crate::error::SipParseError;
use crate::sip_str::SipStr;

use super::kind::{self, NameAddrKind};
use super::name::HeaderName;
use super::name_addr::NameAddr;
use super::name_addr_header::NameAddrHeader;
use super::single_valued::Listed;
use super::uri::UriRole;
use super::value::HeaderValue;

/// One header of the name-addr family: From, To, Contact, Route,
/// Record-Route, Reply-To (RFC 3261 §20), P-Asserted-Identity,
/// P-Preferred-Identity (RFC 3325), Path (RFC 3327), Refer-To (RFC 3515),
/// Service-Route (RFC 3608), Referred-By (RFC 3892), Diversion (RFC 5806),
/// History-Info (RFC 7044) and Remote-Party-ID. Each row is its kind's own
/// constants and reader.
#[derive(Debug, Clone, Copy)]
pub struct AddressHeader {
    header: Listed,
    header_params: bool,
    role: UriRole,
    read: fn(&SipStr) -> Result<NameAddr, SipParseError>,
    read_line: fn(&SipStr) -> Result<Vec<NameAddr>, SipParseError>,
}

/// Every header of the name-addr family, one row per name-addr kind.
const ALL: [AddressHeader; kind::NAME_ADDR_KINDS] = [
    row::<kind::From>(),
    row::<kind::To>(),
    row::<kind::Contact>(),
    row::<kind::Route>(),
    row::<kind::RecordRoute>(),
    row::<kind::Path>(),
    row::<kind::ServiceRoute>(),
    row::<kind::ReferTo>(),
    row::<kind::ReferredBy>(),
    row::<kind::ReplyTo>(),
    row::<kind::Diversion>(),
    row::<kind::HistoryInfo>(),
    row::<kind::RemotePartyId>(),
    row::<kind::PAssertedIdentity>(),
    row::<kind::PPreferredIdentity>(),
];

/// The row of kind `K`.
const fn row<K: NameAddrKind>() -> AddressHeader {
    AddressHeader {
        header: K::HEADER,
        header_params: K::HEADER_PARAMS,
        role: K::ROLE,
        read: read_as::<K>,
        read_line: read_line_as::<K>,
    }
}

/// One value of the header of kind `K`, read by its reader.
fn read_as<K: NameAddrKind>(raw: &SipStr) -> Result<NameAddr, SipParseError> {
    NameAddrHeader::<K>::parse(raw).map(NameAddrHeader::into_addr)
}

/// Every value of one line of the header of kind `K`, read by its reader.
fn read_line_as<K: NameAddrKind>(raw: &SipStr) -> Result<Vec<NameAddr>, SipParseError> {
    NameAddrHeader::<K>::parse_line(raw)
        .map(|values| values.into_iter().map(NameAddrHeader::into_addr).collect())
}

impl AddressHeader {
    /// The address header `name` names, a compact form or any casing read as
    /// its long name; `None` for a header whose value is no name-addr.
    pub fn of(name: &HeaderName) -> Option<Self> {
        ALL.iter().find(|row| row.header.name().same_header(name)).copied()
    }

    /// The header's name.
    pub fn name(&self) -> HeaderName {
        self.header.name()
    }

    /// Whether the grammar has header parameters after the address: every
    /// address header's but P-Asserted-Identity's and P-Preferred-Identity's
    /// (RFC 3325 §9.1).
    pub fn header_params(&self) -> bool {
        self.header_params
    }

    /// What the host of the address's URI is for.
    pub fn role(&self) -> UriRole {
        self.role
    }

    /// One value of the header, one address, read whole by the header's own
    /// reader, the one a received line's value goes through; `Err` names the
    /// refusal.
    pub fn read(&self, value: &str) -> Result<NameAddr, SipParseError> {
        (self.read)(&SipStr::owned(value))
    }

    /// Every address of one line of the header, in written order, read by
    /// the header's own reader of a received line: one for a single-valued
    /// header, each comma-separated value of a list header's line (RFC 3261
    /// §7.3.1); `Err` names the refusal.
    pub fn read_line(&self, line: &str) -> Result<Vec<NameAddr>, SipParseError> {
        (self.read_line)(&SipStr::owned(line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_row_is_its_own_header_found_by_any_spelling_and_no_other_header_is() {
        for (at, row) in ALL.iter().enumerate() {
            let name = row.name();
            let later = ALL.iter().skip(at + 1);
            assert!(later.clone().all(|other| !other.name().same_header(&name)), "{name}");
            let lower = HeaderName::from(name.as_wire_str().to_ascii_lowercase().as_str());
            let found = AddressHeader::of(&lower).map(|found| found.name());
            assert!(found.is_some_and(|found| found.same_header(&name)), "{name}");
        }
        for (compact, long) in [("f", "From"), ("t", "To"), ("m", "Contact"), ("r", "Refer-To")] {
            let found = AddressHeader::of(&HeaderName::from(compact)).map(|row| row.name());
            assert_eq!(found.as_ref().map(HeaderName::as_wire_str), Some(long), "{compact}");
        }
        for name in ["Allow", "Privacy", "Reason", "Call-Info", "Via", "X-Custom"] {
            assert!(AddressHeader::of(&HeaderName::from(name)).is_none(), "{name}");
        }
    }

    #[test]
    fn only_the_rfc_3325_identities_lack_header_parameters() {
        let without: Vec<String> = ALL
            .iter()
            .filter(|row| !row.header_params())
            .map(|row| row.name().as_wire_str().to_owned())
            .collect();
        assert_eq!(without, ["P-Asserted-Identity", "P-Preferred-Identity"]);
    }

    #[test]
    fn the_role_is_the_kinds() {
        let role = |name: &str| AddressHeader::of(&HeaderName::from(name)).map(|row| row.role());
        assert_eq!(role("P-Asserted-Identity"), Some(UriRole::Identity));
        assert_eq!(role("Diversion"), Some(UriRole::Identity));
        assert_eq!(role("Path"), Some(UriRole::Target));
        assert_eq!(role("Reply-To"), Some(UriRole::Target));
    }

    #[test]
    fn a_value_is_read_by_the_headers_own_grammar() {
        let header = |name: &str| match AddressHeader::of(&HeaderName::from(name)) {
            Some(row) => row,
            None => panic!("{name} is no address header"),
        };
        let identity = header("P-Asserted-Identity");
        let read = identity.read("\"Alice\" <sip:alice@example.com>");
        assert_eq!(
            read.ok().and_then(|addr| addr.display().map(str::to_owned)).as_deref(),
            Some("Alice")
        );
        assert!(identity.read("<sip:alice@example.com>;foo=bar").is_err());
        let diversion = header("Diversion");
        let read = diversion.read("<sip:alice@example.com>;reason=unknown");
        assert_eq!(
            read.ok().map(|addr| addr.params().value("reason").map(str::to_owned)),
            Some(Some("unknown".to_owned()))
        );
        assert!(diversion.read("<sip:alice@example.com:99999>").is_err());
        assert!(header("Path").read("<urn:service:sos>").is_err());
        assert!(header("Reply-To").read("<sip:a@example.com>, <sip:b@example.com>").is_err());
    }

    #[test]
    fn a_line_reads_as_every_address_it_holds() {
        let header = |name: &str| match AddressHeader::of(&HeaderName::from(name)) {
            Some(row) => row,
            None => panic!("{name} is no address header"),
        };
        let users = |name: &str, line: &str| -> Option<Vec<String>> {
            let read = header(name).read_line(line).ok()?;
            Some(read.iter().map(|addr| addr.uri().user().unwrap_or_default().to_owned()).collect())
        };
        let two = "<sip:a@example.com>;reason=busy, \"B, C\" <sip:b@example.com>";
        assert_eq!(users("Diversion", two), Some(vec!["a".to_owned(), "b".to_owned()]));
        assert_eq!(
            users("P-Asserted-Identity", "<sip:a@example.com>, <tel:+15550100>"),
            Some(vec!["a".to_owned(), String::new()])
        );
        assert_eq!(users("From", "\"a, b\" <sip:a@example.com>;tag=1"), Some(vec!["a".to_owned()]));
        assert_eq!(users("Diversion", "<sip:a@example.com>, <sip:b@example.com:99999>"), None);
        assert_eq!(users("P-Asserted-Identity", "<sip:a@example.com>;foo=bar"), None);
    }
}
