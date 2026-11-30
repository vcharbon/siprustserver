//! The headers this crate reads, by name: for a caller that holds a header's
//! name and not its type (a configuration that names headers), whether the
//! stack reads that header anywhere, and the reader of its value where the
//! stack has one.

use crate::error::SipParseError;
use crate::sip_str::SipStr;
use crate::{dead_notice, info_package, trace_sample, worker_report};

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
/// constant: RFC 6086's Info Packages, the trace sampling override, and what
/// a worker and a front proxy state on an out-of-dialog OPTIONS.
const NAMED_EXTENSIONS: [&str; 7] = [
    info_package::INFO_PACKAGE,
    info_package::RECV_INFO,
    trace_sample::TRACE_SAMPLE_HEADER,
    worker_report::X_READINESS,
    worker_report::X_INCARNATION,
    worker_report::X_OVERLOAD,
    dead_notice::X_WORKER_DEAD,
];

impl HeaderName {
    /// Whether the stack reads the header this name names, in any casing or
    /// form: a known header, an extension header a value type or the table
    /// of single-valued headers names, or one this crate names as a constant
    /// (`Info-Package`, `Recv-Info`, `X-Trace-Sample`, `X-Readiness`,
    /// `X-Incarnation`, `X-Overload`, `X-Worker-Dead`). Any other is an
    /// extension header the stack reads nowhere.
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
    HeaderReader { read: read_reason, ..row::<TokenParamsHeader<kind::Reason>>() },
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

/// Every value of one `Reason` line, each `cause` it states `1*DIGIT` (RFC
/// 3326 §2), which the reader of a received value leaves to the users of the
/// cause.
fn read_reason(line: &SipStr) -> Result<(), SipParseError> {
    let reasons = super::aliases::Reason::parse_line(line)?;
    match reasons
        .iter()
        .find(|reason| reason.param("cause").is_some() && reason.cause_digits().is_none())
    {
        Some(reason) => Err(SipParseError::new(format!(
            "Reason {:?} states a cause that is no 1*DIGIT (RFC 3326 §2)",
            reason.to_wire()
        ))),
        None => Ok(()),
    }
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
    fn a_reason_states_a_decimal_cause() {
        assert!(reader("Reason").read("Q.850;cause=16;text=\"x\"").is_ok());
        assert!(reader("Reason").read("SIP;text=\"x\"").is_ok());
        let refused = reader("Reason").read("Q.850;cause=abc").unwrap_err();
        assert!(refused.reason.contains("RFC 3326"), "{}", refused.reason);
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
    fn the_stack_reads_every_known_header_and_the_extension_headers_it_names() {
        assert!(HeaderName::KNOWN.iter().all(HeaderName::read_by_stack));
        for name in NAMED_EXTENSIONS.iter().chain(&["p-charging-vector"]) {
            let spelled = HeaderName::from(name.to_ascii_lowercase().as_str());
            assert!(spelled.read_by_stack(), "{name}");
        }
        for name in ["X-Custom", "Session-ID", "X-Icid"] {
            assert!(!HeaderName::from(name).read_by_stack(), "{name}");
        }
    }
}
