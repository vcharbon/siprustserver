//! The headers this crate reads, by name: for a caller that holds a header's
//! name and not its type (a configuration that names headers), whether the
//! stack reads that header anywhere, and the reader of its value where the
//! stack has one.

use crate::error::SipParseError;
use crate::sip_str::SipStr;
use crate::{dead_notice, info_package, outside, probe_signature, trace_sample, worker_report};

use super::cardinality::{Cardinality, Held};
use super::charging::ChargingVector;
use super::credentials::Credentials;
use super::geolocation::{Geolocation, GeolocationError, GeolocationRouting};
use super::id::HeaderKey;
use super::identity::{CSeq, CallId, RAck};
use super::kind;
use super::media_type::MediaType;
use super::name::HeaderName;
use super::name_addr_header::NameAddrHeader;
use super::numeric::NumericHeader;
use super::single_valued::{Listed, SINGLE_VALUED};
use super::token_list::TokenListHeader;
use super::token_params::TokenParamsHeader;
use super::user_to_user::UserToUser;
use super::value::{Folding, HeaderValue};
use super::via::Via;

/// The extension headers this crate reads or writes by a name it holds as a
/// constant: RFC 6086's Info Packages, the trace sampling override, what a
/// worker, a front proxy and a liveness prober state on an out-of-dialog
/// OPTIONS, and what a front proxy and a worker state on their link.
const NAMED_EXTENSIONS: [&str; 9] = [
    info_package::INFO_PACKAGE,
    info_package::RECV_INFO,
    trace_sample::TRACE_SAMPLE_HEADER,
    worker_report::X_READINESS,
    worker_report::X_INCARNATION,
    worker_report::X_OVERLOAD,
    dead_notice::X_WORKER_DEAD,
    probe_signature::X_PROBE_SIGNATURE,
    outside::X_SIPRUST_OUTSIDE,
];

impl HeaderName {
    /// Whether the stack reads the header this name names, in any casing or
    /// form: a known header, an extension header a value type or the table
    /// of single-valued headers names, or one this crate names as a constant
    /// (`Info-Package`, `Recv-Info`, `X-Trace-Sample`, `X-Readiness`,
    /// `X-Incarnation`, `X-Overload`, `X-Worker-Dead`, `X-Probe-Signature`,
    /// `X-Siprust-Outside`).
    /// Any other is an extension header the stack reads nowhere.
    pub fn read_by_stack(&self) -> bool {
        let HeaderKey::Extension(wire) = self.key() else {
            return true;
        };
        let listed = |header: Listed| match header {
            Listed::Known(_) => false,
            Listed::Extension(name) => name.eq_ignore_ascii_case(wire),
        };
        NAMED_EXTENSIONS.iter().any(|name| name.eq_ignore_ascii_case(wire))
            || SINGLE_VALUED.iter().any(|row| listed(row.header))
            || READERS.iter().chain(&OTHER_READERS).any(|row| listed(row.header))
    }
}

/// The reader of one header's value, found by the header's name.
#[derive(Debug, Clone, Copy)]
pub struct HeaderReader {
    header: Listed,
    folding: Folding,
    read: fn(&SipStr) -> Result<(), SipParseError>,
}

/// The reader of each kind's value type, one row per kind.
const READERS: [HeaderReader; kind::KINDS] = [
    row::<NameAddrHeader<kind::From>>(),
    row::<NameAddrHeader<kind::To>>(),
    row::<NameAddrHeader<kind::Contact>>(),
    row::<NameAddrHeader<kind::Route>>(),
    row::<NameAddrHeader<kind::RecordRoute>>(),
    row::<NameAddrHeader<kind::Path>>(),
    row::<NameAddrHeader<kind::ServiceRoute>>(),
    row::<NameAddrHeader<kind::ReferTo>>(),
    row::<NameAddrHeader<kind::ReferredBy>>(),
    row::<NameAddrHeader<kind::ReplyTo>>(),
    row::<NameAddrHeader<kind::Diversion>>(),
    row::<NameAddrHeader<kind::HistoryInfo>>(),
    row::<NameAddrHeader<kind::RemotePartyId>>(),
    row::<NameAddrHeader<kind::PAssertedIdentity>>(),
    row::<NameAddrHeader<kind::PPreferredIdentity>>(),
    row::<TokenListHeader<kind::Require>>(),
    row::<TokenListHeader<kind::ProxyRequire>>(),
    row::<TokenListHeader<kind::Supported>>(),
    row::<TokenListHeader<kind::Unsupported>>(),
    row::<TokenListHeader<kind::Allow>>(),
    row::<TokenListHeader<kind::AllowEvents>>(),
    row::<TokenListHeader<kind::Privacy>>(),
    row::<TokenParamsHeader<kind::Event>>(),
    row::<TokenParamsHeader<kind::SubscriptionState>>(),
    row::<TokenParamsHeader<kind::Accept>>(),
    row::<TokenParamsHeader<kind::ContentDisposition>>(),
    row::<TokenParamsHeader<kind::SessionExpires>>(),
    row::<TokenParamsHeader<kind::RetryAfter>>(),
    row::<TokenParamsHeader<kind::Reason>>(),
    row::<TokenParamsHeader<kind::Replaces>>(),
    row::<TokenParamsHeader<kind::ReferSub>>(),
    row::<NumericHeader<kind::MaxForwards>>(),
    row::<NumericHeader<kind::ContentLength>>(),
    row::<NumericHeader<kind::Expires>>(),
    row::<NumericHeader<kind::MinExpires>>(),
    row::<NumericHeader<kind::MinSe>>(),
    row::<NumericHeader<kind::RSeq>>(),
    row::<Credentials<kind::Authorization>>(),
    row::<Credentials<kind::ProxyAuthorization>>(),
    row::<Credentials<kind::WwwAuthenticate>>(),
    row::<Credentials<kind::ProxyAuthenticate>>(),
];

/// The reader of each value type that is no kind's.
const OTHER_READERS: [HeaderReader; 10] = [
    row::<Via>(),
    row::<CallId>(),
    row::<CSeq>(),
    row::<RAck>(),
    row::<MediaType>(),
    row::<UserToUser>(),
    row::<ChargingVector>(),
    row::<Geolocation>(),
    row::<GeolocationError>(),
    row::<GeolocationRouting>(),
];

/// The row of the value type `H`.
const fn row<H: HeaderValue>() -> HeaderReader {
    let _held: Held = H::HELD;
    HeaderReader {
        header: H::HEADER,
        folding: <H::Lines as Cardinality>::FOLDING,
        read: read_line::<H>,
    }
}

/// Every value of one line of `H`, read by its reader.
fn read_line<H: HeaderValue>(line: &SipStr) -> Result<(), SipParseError> {
    H::parse_line(line).map(drop)
}

impl HeaderReader {
    /// The reader of the header `name` names, a compact form or any casing
    /// read as its long name; `None` for a header the stack has no value
    /// type for.
    pub fn of(name: &HeaderName) -> Option<Self> {
        READERS
            .iter()
            .chain(&OTHER_READERS)
            .find(|row| row.header.name().same_header(name))
            .copied()
    }

    /// The header's name.
    pub fn name(&self) -> HeaderName {
        self.header.name()
    }

    /// How the wire lays out several values of the header; a
    /// [`Folding::SetPerLine`] header's value is a set of tokens, separated
    /// as [`HeaderName::item_separator`] says.
    pub fn folding(&self) -> Folding {
        self.folding
    }

    /// One line of the header, every value on it read by the header's own
    /// reader, the one a received line goes through; `Err` names the
    /// refusal.
    pub fn read(&self, line: &str) -> Result<(), SipParseError> {
        (self.read)(&SipStr::owned(line))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(name: &str) -> HeaderReader {
        match HeaderReader::of(&HeaderName::from(name)) {
            Some(reader) => reader,
            None => panic!("{name} has no reader"),
        }
    }

    #[test]
    fn each_row_is_its_own_header_found_by_any_spelling() {
        let rows: Vec<&HeaderReader> = READERS.iter().chain(&OTHER_READERS).collect();
        for (at, row) in rows.iter().enumerate() {
            let name = row.name();
            assert!(
                rows.iter().skip(at + 1).all(|other| !other.name().same_header(&name)),
                "{name}"
            );
            let lower = HeaderName::from(name.as_wire_str().to_ascii_lowercase().as_str());
            let found = HeaderReader::of(&lower).map(|found| found.name());
            assert!(found.is_some_and(|found| found.same_header(&name)), "{name}");
        }
        assert_eq!(reader("k").name(), HeaderName::Supported);
        for name in ["Call-Info", "Priority", "Subject", "X-Custom"] {
            assert!(HeaderReader::of(&HeaderName::from(name)).is_none(), "{name}");
        }
    }

    #[test]
    fn a_line_is_read_by_the_headers_own_reader() {
        assert!(reader("Expires").read("3600").is_ok());
        assert!(reader("Expires").read("abc").is_err());
        assert!(reader("Retry-After").read("abc").is_err());
        assert!(reader("Privacy").read("id; header").is_ok());
        assert!(reader("Privacy").read("id;;,,").is_err());
        assert!(reader("Allow").read("INVITE, ACK").is_ok());
        assert!(reader("Allow").read("INVITE,,,  ;").is_err());
        assert!(reader("p-charging-vector").read("icid-value=555").is_ok());
        assert!(reader("P-Charging-Vector").read("orig-ioi=example").is_err());
        assert!(reader("Diversion").read("<sip:a@example.com>, <sip:b@example.com>").is_ok());
    }

    #[test]
    fn a_reason_by_name_is_read_as_a_received_line_is() {
        let lines = [
            ("Q.850;cause=16;text=\"x\"", true),
            ("SIP;text=\"x\"", true),
            ("Q.850;cause=abc", true),
            ("Q.850;cause=\"16\"", true),
            ("Q.850;cause=", true),
            ("Q.850;cause=99999999999999999999", true),
            (";cause=16", false),
            ("<Q.850>;cause=16", false),
        ];
        for (line, read) in lines {
            let received = super::super::aliases::Reason::parse_line(&SipStr::owned(line));
            assert_eq!(received.is_ok(), read, "{line}");
            assert_eq!(reader("Reason").read(line).is_ok(), read, "{line}");
        }
    }

    #[test]
    fn a_token_set_header_is_folded_one_set_per_line() {
        for name in ["Allow", "Supported", "Privacy", "Require"] {
            assert_eq!(reader(name).folding(), Folding::SetPerLine, "{name}");
        }
        for name in ["Reason", "Diversion", "Expires", "Accept"] {
            assert_ne!(reader(name).folding(), Folding::SetPerLine, "{name}");
        }
    }

    #[test]
    fn the_stack_reads_every_known_header_and_no_other_extension() {
        assert!(HeaderName::KNOWN.iter().all(HeaderName::read_by_stack));
        assert!(HeaderName::from("p-charging-vector").read_by_stack());
        assert!(HeaderName::from("x-overload").read_by_stack());
        for name in ["X-Custom", "Session-ID", "X-Icid"] {
            assert!(!HeaderName::from(name).read_by_stack(), "{name}");
        }
    }

    /// The text of every source file of the crate outside its tests: a
    /// `tests` directory, a `tests.rs` and a `*_tests.rs` file left out, a
    /// file read up to its first `#[cfg(test)]`.
    fn sources() -> Vec<String> {
        let mut dirs = vec![std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))];
        let mut texts = Vec::new();
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).expect("the source tree reads") {
                let path = entry.expect("an entry").path();
                let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
                if path.is_dir() {
                    if name != "tests" {
                        dirs.push(path);
                    }
                } else if name.ends_with(".rs")
                    && name != "tests.rs"
                    && !name.ends_with("_tests.rs")
                {
                    let text = std::fs::read_to_string(&path).expect("a source reads");
                    texts.push(text.split("#[cfg(test)]").next().unwrap_or_default().to_owned());
                }
            }
        }
        texts
    }

    /// The value of each `&str` constant of `text` spelled as a header name:
    /// an upper-case letter first, then letters, digits and at least one `-`.
    fn header_constants(text: &str) -> Vec<String> {
        text.lines()
            .filter_map(|line| {
                line.split_once("const ")?.1.split_once(": &str = \"")?.1.split_once('"')
            })
            .map(|(value, _)| value)
            .filter(|value| {
                value.bytes().next().is_some_and(|first| first.is_ascii_uppercase())
                    && value.contains('-')
                    && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn every_header_name_the_crate_holds_as_a_constant_is_read_by_the_stack() {
        let names: Vec<String> = sources().iter().flat_map(|text| header_constants(text)).collect();
        assert!(names.iter().any(|name| name == "X-Worker-Dead"), "{names:?}");
        for name in &names {
            assert!(HeaderName::from(name.as_str()).read_by_stack(), "{name}");
        }
    }

    #[test]
    fn every_value_type_that_is_no_kinds_has_a_row() {
        let types: usize =
            sources().iter().map(|text| text.matches("impl HeaderValue for ").count()).sum();
        assert_eq!(types, OTHER_READERS.len());
    }
}
