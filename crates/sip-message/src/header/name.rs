//! [`HeaderName`] — the header identity every reader dispatches on — and
//! [`HeaderId`], the one-byte identity of a known header a parsed message
//! stores per line.

use super::id::HeaderKey;
use crate::parser::custom::compact_forms::{compact_form_canonical, expanded_name};
use crate::sip_str::SipStr;

/// Declares the known-name variants and their canonical wire spellings in one
/// place, so the enum, the name table and the rendering can never disagree.
macro_rules! known_header_names {
    ($($variant:ident => $wire:literal),+ $(,)?) => {
        /// A header's identity. Known names are unit variants — comparing,
        /// matching and hashing a header name costs no string work — and an
        /// extension header carries its wire spelling in [`Other`](Self::Other).
        ///
        /// Resolution is casing- and compact-form-insensitive: `v`, `V` and
        /// `Via` all resolve to [`Via`](Self::Via), so a reader can never miss
        /// a header for having probed the long form only.
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub enum HeaderName {
            $($variant,)+
            /// An extension header, holding the name exactly as it appeared.
            Other(SipStr),
        }

        /// The identity of a known header in one byte: what a parsed message
        /// stores beside each header line, so a reader compares ids instead
        /// of names. Declaration order matches [`HeaderName`]'s.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(u8)]
        pub enum HeaderId {
            $($variant,)+
        }

        impl HeaderId {
            /// Every known header, in declaration order.
            pub const ALL: &'static [HeaderId] = &[$(HeaderId::$variant,)+];

            /// The canonical wire spelling.
            pub const fn wire(self) -> &'static str {
                match self {
                    $(HeaderId::$variant => $wire,)+
                }
            }

            /// The [`HeaderName`] this id stands for.
            pub const fn name(self) -> HeaderName {
                match self {
                    $(HeaderId::$variant => HeaderName::$variant,)+
                }
            }
        }

        impl HeaderName {
            /// Every name resolvable to a unit variant, in declaration order.
            pub const KNOWN: &'static [HeaderName] = &[$(HeaderName::$variant,)+];

            /// The canonical wire spelling — the only casing this crate emits.
            pub fn as_wire_str(&self) -> &str {
                match self {
                    $(HeaderName::$variant => $wire,)+
                    HeaderName::Other(name) => name.as_str(),
                }
            }

            /// The id of a unit variant; `None` for [`Other`](Self::Other),
            /// whatever it spells (see [`key`](Self::key)).
            pub const fn id(&self) -> Option<HeaderId> {
                match self {
                    $(HeaderName::$variant => Some(HeaderId::$variant),)+
                    HeaderName::Other(_) => None,
                }
            }
        }
    };
}

known_header_names! {
    Accept => "Accept",
    AcceptEncoding => "Accept-Encoding",
    AcceptLanguage => "Accept-Language",
    AlertInfo => "Alert-Info",
    Allow => "Allow",
    AllowEvents => "Allow-Events",
    AuthenticationInfo => "Authentication-Info",
    Authorization => "Authorization",
    CallId => "Call-ID",
    CallInfo => "Call-Info",
    Contact => "Contact",
    ContentDisposition => "Content-Disposition",
    ContentEncoding => "Content-Encoding",
    ContentLanguage => "Content-Language",
    ContentLength => "Content-Length",
    ContentTransferEncoding => "Content-Transfer-Encoding",
    ContentType => "Content-Type",
    CSeq => "CSeq",
    Date => "Date",
    Diversion => "Diversion",
    ErrorInfo => "Error-Info",
    Event => "Event",
    Expires => "Expires",
    From => "From",
    Geolocation => "Geolocation",
    GeolocationError => "Geolocation-Error",
    GeolocationRouting => "Geolocation-Routing",
    HistoryInfo => "History-Info",
    InReplyTo => "In-Reply-To",
    MaxForwards => "Max-Forwards",
    MimeVersion => "MIME-Version",
    MinExpires => "Min-Expires",
    MinSe => "Min-SE",
    Organization => "Organization",
    PAccessNetworkInfo => "P-Access-Network-Info",
    PAssertedIdentity => "P-Asserted-Identity",
    PEarlyMedia => "P-Early-Media",
    PPreferredIdentity => "P-Preferred-Identity",
    Path => "Path",
    Priority => "Priority",
    Privacy => "Privacy",
    ProxyAuthenticate => "Proxy-Authenticate",
    ProxyAuthorization => "Proxy-Authorization",
    ProxyRequire => "Proxy-Require",
    RAck => "RAck",
    Reason => "Reason",
    RecordRoute => "Record-Route",
    ReferSub => "Refer-Sub",
    ReferTo => "Refer-To",
    ReferredBy => "Referred-By",
    RemotePartyId => "Remote-Party-ID",
    Replaces => "Replaces",
    ReplyTo => "Reply-To",
    Require => "Require",
    ResourcePriority => "Resource-Priority",
    RetryAfter => "Retry-After",
    Route => "Route",
    RSeq => "RSeq",
    Server => "Server",
    ServiceRoute => "Service-Route",
    SessionExpires => "Session-Expires",
    Subject => "Subject",
    SubscriptionState => "Subscription-State",
    Supported => "Supported",
    Timestamp => "Timestamp",
    To => "To",
    Unsupported => "Unsupported",
    UserAgent => "User-Agent",
    UserToUser => "User-to-User",
    Via => "Via",
    Warning => "Warning",
    WwwAuthenticate => "WWW-Authenticate",
}

impl HeaderName {
    /// The variant `name` resolves to, or `None` for an extension header.
    /// Allocation-free, and a bounded number of byte compares whatever the
    /// name — the probe a dispatch loop runs per header.
    pub fn known(name: &str) -> Option<HeaderName> {
        HeaderId::of(name).map(HeaderId::name)
    }

    /// The identity of a parsed header name. An extension header shares the
    /// message image with its `SipStr` rather than copying its bytes; one
    /// named by its compact form is named by its long name.
    pub fn of(name: &SipStr) -> HeaderName {
        Self::known(name.as_str()).unwrap_or_else(|| match compact_form_canonical(name.as_str()) {
            Some(long) => HeaderName::Other(SipStr::from_static(long)),
            None => HeaderName::Other(name.clone()),
        })
    }

    /// The header this name identifies: a unit variant by its id, and an
    /// [`Other`](Self::Other) that spells a known name — a compact form, an
    /// odd casing — by that known name's id; an extension header by its long
    /// name, whichever form spells it.
    pub fn key(&self) -> HeaderKey<'_> {
        match (self.id(), self) {
            (Some(id), _) => HeaderKey::Known(id),
            (None, HeaderName::Other(text)) => match HeaderId::of(text.as_str()) {
                Some(id) => HeaderKey::Known(id),
                None => HeaderKey::Extension(expanded_name(text.as_str())),
            },
            (None, _) => HeaderKey::Extension(self.as_wire_str()),
        }
    }

    /// Whether both spellings name the same header. An extension name that
    /// happens to be a known spelling — a compact form, an odd casing — IS that
    /// known name: identity is the header, not the bytes that wrote it.
    pub fn same_header(&self, other: &HeaderName) -> bool {
        self.key() == other.key()
    }

    /// Whether `wire` — a header name exactly as it appeared — is this name.
    /// Allocation-free, and casing- and compact-form-insensitive, so it is the
    /// probe a header-list scan runs per line.
    pub fn matches(&self, wire: &str) -> bool {
        self.key().matches(wire)
    }
}

impl std::fmt::Display for HeaderName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_wire_str())
    }
}

impl From<&str> for HeaderName {
    /// The header `name` names, an extension header named by its compact
    /// form named by its long name.
    fn from(name: &str) -> Self {
        Self::known(name).unwrap_or_else(|| HeaderName::Other(SipStr::owned(expanded_name(name))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_name_resolves_from_its_own_wire_spelling() {
        for name in HeaderName::KNOWN {
            assert_eq!(HeaderName::known(name.as_wire_str()).as_ref(), Some(name));
        }
    }

    #[test]
    fn resolution_ignores_casing() {
        assert_eq!(HeaderName::known("CALL-ID"), Some(HeaderName::CallId));
        assert_eq!(HeaderName::known("cseq"), Some(HeaderName::CSeq));
        assert_eq!(HeaderName::known("wWw-AuThEnTiCaTe"), Some(HeaderName::WwwAuthenticate));
    }

    #[test]
    fn compact_forms_resolve_to_the_long_name() {
        assert_eq!(HeaderName::known("v"), Some(HeaderName::Via));
        assert_eq!(HeaderName::known("F"), Some(HeaderName::From));
        assert_eq!(HeaderName::known("t"), Some(HeaderName::To));
        assert_eq!(HeaderName::known("i"), Some(HeaderName::CallId));
        assert_eq!(HeaderName::known("m"), Some(HeaderName::Contact));
        assert_eq!(HeaderName::known("k"), Some(HeaderName::Supported));
        assert_eq!(HeaderName::known("l"), Some(HeaderName::ContentLength));
        assert_eq!(HeaderName::known("c"), Some(HeaderName::ContentType));
        assert_eq!(HeaderName::known("e"), Some(HeaderName::ContentEncoding));
        assert_eq!(HeaderName::known("s"), Some(HeaderName::Subject));
        assert_eq!(HeaderName::known("o"), Some(HeaderName::Event));
        assert_eq!(HeaderName::known("U"), Some(HeaderName::AllowEvents));
        assert_eq!(HeaderName::known("r"), Some(HeaderName::ReferTo));
        assert_eq!(HeaderName::known("b"), Some(HeaderName::ReferredBy));
        assert_eq!(HeaderName::known("x"), Some(HeaderName::SessionExpires));
    }

    #[test]
    fn a_name_kept_verbatim_still_identifies_its_header() {
        let odd = HeaderName::Other(SipStr::owned("p-AsSeRtEd-IdEnTiTy"));
        assert!(odd.same_header(&HeaderName::PAssertedIdentity));
        assert!(HeaderName::PAssertedIdentity.same_header(&odd));
        let compact = HeaderName::Other(SipStr::owned("c"));
        assert!(compact.same_header(&HeaderName::ContentType));
        assert!(!compact.same_header(&HeaderName::ContentLength));
        let extension = HeaderName::Other(SipStr::owned("X-Overload"));
        assert!(extension.same_header(&HeaderName::Other(SipStr::owned("x-overload"))));
        assert!(!extension.same_header(&HeaderName::Subject));
    }

    #[test]
    fn an_extension_header_keeps_its_wire_spelling() {
        assert_eq!(HeaderName::known("X-Overload"), None);
        let name = HeaderName::of(&SipStr::owned("X-Overload"));
        assert_eq!(name, HeaderName::Other(SipStr::owned("X-Overload")));
        assert_eq!(name.as_wire_str(), "X-Overload");
    }

    #[test]
    fn known_names_render_canonically() {
        assert_eq!(HeaderName::CallId.to_string(), "Call-ID");
        assert_eq!(HeaderName::from("V").as_wire_str(), "Via");
    }

    #[test]
    fn empty_name_resolves_to_nothing() {
        assert_eq!(HeaderName::known(""), None);
    }
}
