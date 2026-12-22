//! [`Uri`] — the one parsed URI shape, and [`HostPort`] — the one
//! host-and-optional-port shape.
//!
//! Every URI a message carries (Request-URI, the URI inside a name-addr, a Via
//! sent-by) is this type: a reader asks the value for its host and port instead
//! of peeling a string.

use std::borrow::Cow;

use crate::error::SipParseError;
use crate::sip_str::SipStr;

use super::params::{ParamValue, Params};
use super::wire::Wire;

mod equivalent;
mod escape;
mod host_port;
mod next_hop;
mod param_value;
mod params;
mod read;
mod tel;
mod user_normal;
mod user_part;
pub use host_port::HostPort;
pub(crate) use read::read_sent_by;

/// What a URI's host is for, the one axis on which its grammar varies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriRole {
    /// A host a request is sent to or routed on (Request-URI, Contact, Route,
    /// Record-Route, Via, Refer-To): RFC 3261's `hostname`, its top label
    /// starting with a letter, so no resolver reads it as an IPv4 literal.
    Target,
    /// A host that names a party and is never resolved (From, To, the identity
    /// headers): the top label may also start with a digit (RFC 1123 §2.1).
    Identity,
}

/// A SIP/SIPS/tel/any-scheme URI.
///
/// A URI read off the wire renders the bytes it was read from until an update
/// touches it: RFC 3261 §16.6 forbids a proxy rewriting a Request-URI it is not
/// retargeting, and §9.1 / §17.1.1.3 require the CANCEL and the non-2xx ACK to
/// carry the INVITE's Request-URI unchanged. `==` compares the parts as read,
/// byte for byte and parameters in order; the text read from plays no part.
/// Whether two URIs name one resource is [`equivalent`](Self::equivalent).
///
/// A URI of a scheme other than sip, sips or tel is opaque: it keeps its
/// scheme-specific part whole and names no user, host, port, parameter or
/// escaped header.
#[derive(Debug, Clone, Eq)]
pub struct Uri {
    scheme: SipStr,
    user: Option<SipStr>,
    authority: HostPort,
    params: Params,
    /// The `?a=b&c=d` escaped-header list (RFC 3261 §19.1.1), verbatim. A
    /// sip/sips pair always carries a value; a tel pair written without its
    /// `=` carries none and renders back without one.
    headers: Vec<(SipStr, Option<SipStr>)>,
    /// The scheme-specific part of a URI of an opaque scheme.
    opaque_part: Option<SipStr>,
    /// The text this URI was read from, dropped by the first update.
    source: Option<SipStr>,
    /// The parameter names whose second, identical copy the read collapsed.
    repeated: Option<Box<[SipStr]>>,
}

impl PartialEq for Uri {
    fn eq(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.user == other.user
            && self.authority == other.authority
            && self.params == other.params
            && self.headers == other.headers
            && self.opaque_part == other.opaque_part
    }
}

/// The scheme this stack originates URIs under.
const SIP_SCHEME: SipStr = SipStr::from_static("sip");

impl Uri {
    /// A `sip:host` URI.
    pub fn sip(host: impl Into<SipStr>) -> Self {
        Self::new(SIP_SCHEME, None::<SipStr>, HostPort::new(host, None))
    }

    /// A `sip:user@host` URI.
    pub fn sip_user(user: impl Into<SipStr>, host: impl Into<SipStr>) -> Self {
        Self::new(SIP_SCHEME, Some(user), HostPort::new(host, None))
    }

    /// The sip URI at `host:port` naming this URI's user: a sip or sips URI's
    /// user part, or a tel URI's whole telephone-subscriber with its
    /// parameters in the user part and `user=phone` (RFC 3261 §19.1.6);
    /// `sip:host:port` where this URI names no user.
    pub fn sip_at(&self, host: &str, port: u16) -> Uri {
        let at = Uri::sip(SipStr::owned(host)).with_port(port);
        if self.scheme.eq_ignore_ascii_case("tel") {
            let mut user = Wire::new();
            user.str(self.authority.host());
            self.params.render(&mut user);
            return at
                .with_user(SipStr::owned(user.as_str()))
                .with_param("user", ParamValue::Token(SipStr::from_static("phone")));
        }
        match self.user().filter(|user| !user.is_empty()) {
            Some(user) => at.with_user(SipStr::owned(user)),
            None => at,
        }
    }

    pub fn new(
        scheme: impl Into<SipStr>,
        user: Option<impl Into<SipStr>>,
        authority: HostPort,
    ) -> Self {
        Self {
            scheme: scheme.into(),
            user: user.map(Into::into),
            authority,
            params: Params::new(),
            headers: Vec::new(),
            opaque_part: None,
            source: None,
            repeated: None,
        }
    }

    /// A value that could not be read as a URI, kept whole so a reader can
    /// still see what the peer sent.
    pub fn opaque(text: impl Into<SipStr>) -> Self {
        let text: SipStr = text.into();
        Self {
            scheme: SipStr::EMPTY,
            user: None,
            authority: HostPort::whole(text.clone()),
            params: Params::new(),
            headers: Vec::new(),
            opaque_part: None,
            source: Some(text),
            repeated: None,
        }
    }

    /// Whether this value could not be read as a URI and is kept whole — the
    /// state [`opaque`](Self::opaque) puts it in. A router must not resolve one:
    /// its host and port mean nothing. A URI read under a scheme that names no
    /// host is another state: see [`opaque_part`](Self::opaque_part).
    pub fn is_opaque(&self) -> bool {
        self.scheme.is_empty()
    }

    pub fn scheme(&self) -> &str {
        self.scheme.as_str()
    }

    /// Whether a raw value already opens with a URI scheme (RFC 3261 §25.1:
    /// `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` then `":"`). A
    /// colon alone does not say so — `anonymous@10.0.0.1:5060` carries a PORT
    /// colon, and reading it as a scheme mints a name-addr holding no URI.
    pub fn value_has_scheme(value: &str) -> bool {
        let bytes = crate::whitespace::trim(value).as_bytes();
        let Some(&first) = bytes.first() else { return false };
        if !first.is_ascii_alphabetic() {
            return false;
        }
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b':' => return i > 0,
                b if b.is_ascii_alphanumeric() => {}
                b'+' | b'-' | b'.' => {}
                _ => return false,
            }
        }
        false
    }

    pub fn is_secure(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("sips")
    }

    /// Whether the scheme is sip or sips, in any case (RFC 3986 §3.1).
    pub fn is_sip_or_sips(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("sip") || self.is_secure()
    }

    /// The scheme-specific part of a URI whose scheme is neither sip, sips nor
    /// tel, kept whole; `None` for those three, whose parts the other
    /// accessors read. Such a URI names no host, nor does a tel one, whose
    /// number is a subscriber (RFC 3966): a router resolves only a URI that
    /// [`is_sip_or_sips`](Self::is_sip_or_sips).
    pub fn opaque_part(&self) -> Option<&str> {
        self.opaque_part.as_ref().map(SipStr::as_str)
    }

    /// The whole userinfo, a password included; `None` when the URI names no
    /// user.
    pub fn user(&self) -> Option<&str> {
        self.user.as_ref().map(SipStr::as_str)
    }

    /// The userinfo without its password (RFC 3261 §19.1.1 `userinfo = ( user
    /// / telephone-subscriber ) [ ":" password ]`): the user or
    /// telephone-subscriber, its own `;`-parameters kept, up to the first
    /// `:`, which neither holds raw. `None` when the URI names no user.
    pub fn user_without_password(&self) -> Option<&str> {
        let userinfo = self.user()?;
        Some(userinfo.split_once(':').map_or(userinfo, |(user, _)| user))
    }

    /// The telephone-subscriber of a tel URI, its parameters dropped (RFC
    /// 3966 §3), as written; `None` for any other scheme. A tel URI has no
    /// userinfo: the subscriber is what it names.
    pub fn tel_subscriber(&self) -> Option<&str> {
        let tel = self.scheme.eq_ignore_ascii_case("tel");
        tel.then(|| self.authority.host().split(';').next().unwrap_or_default())
    }

    pub fn host(&self) -> &str {
        self.authority.host()
    }

    pub fn port(&self) -> Option<u16> {
        self.authority.port()
    }

    /// Host and effective port — the replacement for peeling a URI string down
    /// to a transport destination.
    pub fn host_port(&self) -> (&str, u16) {
        self.authority.pair()
    }

    pub fn authority(&self) -> &HostPort {
        &self.authority
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The URI parameter named `name`, as [`same_uri_param`](Self::same_uri_param)
    /// tells names.
    pub fn param(&self, name: &str) -> Option<&ParamValue> {
        self.params.get_by(name, Self::same_uri_param)
    }

    /// Whether this URI carries `;lr` — a loose router (RFC 3261 §19.1.1).
    pub fn is_loose_route(&self) -> bool {
        self.param("lr").is_some()
    }

    /// The escaped-header pairs in wire order, undecoded. A pair the peer wrote
    /// without an `=` yields `None` — a name carrying no value, kept apart from
    /// one carrying an empty one.
    pub fn escaped_headers(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.headers.iter().map(|(k, v)| (k.as_str(), v.as_ref().map(SipStr::as_str)))
    }

    /// One escaped header, percent-decoded. `None` when absent, written without
    /// a value, or malformed.
    pub fn escaped_header(&self, name: &str) -> Option<String> {
        let raw = self
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.as_ref())?
            .as_str();
        crate::parser::custom::structured_headers::decode_uri_component(raw).ok()
    }

    /// The text this URI was read from, or `None` when it was built from parts
    /// or has been updated since.
    pub fn source(&self) -> Option<&str> {
        self.source.as_ref().map(SipStr::as_str)
    }

    /// The wire text of this URI: borrowed while it still carries the bytes it
    /// was read from, rendered from its parts otherwise. The read a consumer
    /// wants when it displays or text-matches a URI it never edits.
    pub fn text(&self) -> Cow<'_, str> {
        match &self.source {
            Some(source) => Cow::Borrowed(source.as_str()),
            None => {
                let mut out = Wire::new();
                self.render(&mut out);
                Cow::Owned(out.as_str().to_owned())
            }
        }
    }

    /// The canonical USER identity this URI names, for comparison across
    /// entities: the user of a sip URI with its password and its `;`-params
    /// (`verstat`, `phone-context`) dropped, or the subscriber of a tel URI. A
    /// phone-shaped identity — optional `+` then digits, RFC 3966 visual
    /// separators `-`, `.`, `(`, `)` allowed — normalizes by dropping the
    /// separators, so `tel:+1-408-555-1212` and `sip:+14085551212@host` name
    /// the same subscriber. Scheme, host, port and parameters never
    /// participate. `None` for a userless sip URI.
    pub fn user_identity(&self) -> Option<String> {
        let raw = match self.tel_subscriber() {
            Some(subscriber) => subscriber,
            None => self.user_without_password()?,
        };
        let user = raw.split(';').next().unwrap_or("");
        if user.is_empty() {
            return None;
        }
        let stripped: String =
            user.chars().filter(|c| !matches!(c, '-' | '.' | '(' | ')')).collect();
        let digits = stripped.strip_prefix('+').unwrap_or(&stripped);
        let phone_shaped = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        Some(if phone_shaped { stripped } else { user.to_string() })
    }

    /// The dialled DIGITS of this URI's user identity: every non-digit dropped,
    /// then one leading `00` or `0` (international / trunk prefix) removed, so
    /// `tel:+1-555-0123`, `sip:0015550123@h` and `sip:15550123@h;npdi` all read `15550123`.
    /// `None` when the identity carries no digit at all (`sip:anonymous@…`) —
    /// a caller comparing subscribers falls back to [`Uri::user_identity`].
    pub fn user_digits(&self) -> Option<String> {
        let identity = self.user_identity()?;
        let digits: String = identity.chars().filter(char::is_ascii_digit).collect();
        if digits.is_empty() {
            return None;
        }
        let trimmed = digits.strip_prefix("00").or_else(|| digits.strip_prefix('0'));
        Some(trimmed.unwrap_or(&digits).to_string())
    }

    /// Whether two URIs name the same user identity. The comparison is
    /// BYTE-EXACT because the user part is case-sensitive (RFC 3261 §19.1.4);
    /// phone-shaped identities are already normalized, so case plays no part
    /// in them. `false` when either side names no user.
    pub fn same_user_identity(&self, other: &Uri) -> bool {
        match (self.user_identity(), other.user_identity()) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// This URI rendered from its parsed parts instead of the text it was read
    /// from — canonical spelling, for a caller that wants one.
    pub fn normalized(mut self) -> Self {
        self.source = None;
        self
    }

    pub fn with_user(mut self, user: impl Into<SipStr>) -> Self {
        self.user = Some(user.into());
        self.normalized()
    }

    pub fn without_user(mut self) -> Self {
        self.user = None;
        self.normalized()
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.authority = self.authority.with_port(port);
        self.normalized()
    }

    /// This URI at another host and port, every other part kept.
    pub fn with_authority(mut self, authority: HostPort) -> Self {
        self.authority = authority;
        self.normalized()
    }

    /// This URI with the URI parameter `name` holding `value`: in place of
    /// the one [`same_uri_param`](Self::same_uri_param) tells is `name`'s,
    /// its name kept as written, or after the others.
    pub fn with_param(mut self, name: impl Into<SipStr>, value: ParamValue) -> Self {
        self.params.set_by(name, value, Self::same_uri_param);
        self.normalized()
    }

    pub fn with_flag(self, name: impl Into<SipStr>) -> Self {
        self.with_param(name, ParamValue::Flag)
    }

    /// This URI without the URI parameters
    /// [`same_uri_param`](Self::same_uri_param) tells are `name`'s.
    pub fn without_param(mut self, name: &str) -> Self {
        self.params.remove_by(name, Self::same_uri_param);
        self.normalized()
    }

    /// This URI with its `?a=b` escaped-header list dropped — what a
    /// Request-URI may carry (RFC 3261 §19.1.1 forbids escaped headers there,
    /// so a URI taken from Refer-To or a redirect Contact is reduced by this
    /// before it becomes one).
    pub fn without_escaped_headers(mut self) -> Self {
        self.headers.clear();
        self.normalized()
    }

    /// Read a whole URI, surrounding whitespace aside, as a [`UriRole::Target`].
    /// The value must carry a scheme colon; anything looser is
    /// [`opaque`](Self::opaque) territory, not a URI. A `sip` / `sips` URI is
    /// held to the RFC 3261 §25.1 grammar byte for byte; another scheme to the
    /// URI character set, and read opaque unless it is tel (ADR-0053).
    pub fn parse(raw: &SipStr) -> Result<Self, SipParseError> {
        Self::parse_as(raw, UriRole::Target)
    }

    /// [`parse`](Self::parse) in the given role.
    pub fn parse_as(raw: &SipStr, role: UriRole) -> Result<Self, SipParseError> {
        Self::read_exact(&raw.trimmed(), role)
    }

    /// Read all of `value` as one URI, whitespace included: the reading of a
    /// URI whose surroundings already delimit it (a Request-URI, the inside of
    /// `<...>`), where a space is a byte of the URI and refuses it.
    ///
    /// A parameter written twice with one value reads as one copy, and the
    /// text the URI renders is the text read without the second, so it carries
    /// one copy wherever it goes (§19.1.4 compares a parameter by value); its
    /// name is [`repeated_params`](Self::repeated_params). One written twice
    /// with two values is refused.
    pub(crate) fn read_exact(value: &SipStr, role: UriRole) -> Result<Self, SipParseError> {
        let read::UriParts { scheme, user, authority, params, headers, opaque, repeated } =
            read::read(value, role)?;
        let (source, repeated) = match repeated.names.is_empty() {
            true => (value.clone(), None),
            false => (without(value, &repeated.segments), Some(repeated.names.into_boxed_slice())),
        };
        Ok(Self {
            scheme,
            user,
            authority,
            params,
            headers,
            opaque_part: opaque,
            source: Some(source),
            repeated,
        })
    }

    /// The parameter names this URI was read with twice, one value each time:
    /// a shape RFC 3261 §19.1.1 forbids, which an ingress gate refuses unless
    /// its deployment names it (ADR-0001, exemptions).
    pub fn repeated_params(&self) -> impl Iterator<Item = &str> {
        self.repeated.iter().flat_map(|names| names.iter()).map(SipStr::as_str)
    }

    /// [`parse`](Self::parse), falling back to [`opaque`](Self::opaque): text no
    /// reader accepts is **carried whole** rather than refused.
    ///
    /// Two lanes only, and in both of them carrying the bytes forward verbatim
    /// is the feature:
    ///   - a **reader** converting an already-gated message, where losing what
    ///     the peer wrote is worse than holding an address this stack cannot
    ///     take apart (the parser's own strict gates decide admissibility);
    ///   - **test-side replay emission**, where a scenario states an address as
    ///     text and the wire must carry that spelling back.
    ///
    /// NEVER on a path that routes, addresses or answers a call. There a value
    /// that does not read is an [`Err`] the caller propagates to a seam that can
    /// act on it — the opaque URI's host is the whole raw text, so routing on
    /// one dials an address nobody named.
    pub fn parse_or_verbatim(raw: &SipStr) -> Self {
        Self::parse(raw).unwrap_or_else(|_| Self::opaque(raw.clone()))
    }

    pub fn render(&self, out: &mut Wire) {
        if let Some(source) = &self.source {
            out.str(source.as_str());
            return;
        }
        if self.scheme.is_empty() {
            out.str(self.authority.host());
            return;
        }
        out.str(self.scheme.as_str());
        out.byte(b':');
        if let Some(part) = &self.opaque_part {
            out.str(part.as_str());
        } else {
            if let Some(user) = &self.user {
                out.str(user.as_str());
                out.byte(b'@');
            }
            self.authority.render(out);
        }
        self.params.render(out);
        for (i, (name, value)) in self.headers.iter().enumerate() {
            out.byte(if i == 0 { b'?' } else { b'&' });
            out.str(name.as_str());
            if let Some(value) = value {
                out.byte(b'=');
                out.str(value.as_str());
            }
        }
    }
}

/// `value` with the byte ranges `cut` (in order, apart) left out.
fn without(value: &SipStr, cut: &[std::ops::Range<usize>]) -> SipStr {
    let text = value.as_str();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for range in cut {
        out.push_str(text.get(at..range.start).unwrap_or_default());
        at = range.end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    SipStr::owned(&out)
}

impl std::fmt::Display for Uri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut w = Wire::new();
        self.render(&mut w);
        f.write_str(w.as_str())
    }
}

#[cfg(test)]
mod tests;
