//! The capability set a UA advertises: the methods it accepts (`Allow`, RFC
//! 3261 §20.5), the option tags it understands (`Supported`, §20.37) and the
//! body types it takes (`Accept`, §20.1).
//!
//! Each half is a *value* — a token set, or a list of media ranges — that a
//! caller states and the generators render once at freeze. Each half is also
//! OPTIONAL: `None` carries no line, which §20.5 reads as "nothing stated",
//! and is distinct from a present-but-empty half, which renders a value-less
//! line and states the empty set. A face that carries a peer's advertisement
//! across a back-to-back UA states what the peer stated
//! ([`CapabilitySet::relayed`]) less what the stack does not serve
//! ([`CapabilitySet::served`]); [`CapabilitySet::default`] is the stack's own
//! set, for the messages the stack answers on its own behalf.
//!
//! The token sets are the grammar barrier: an entry that is not an RFC 3261
//! §25.1 `token` never enters one, so a set built from caller-supplied strings
//! cannot render a second value or inject a header line.

pub use super::relay::WITHHELD_OPTION_TAGS;
use crate::draft::Entry;
use crate::header::kind::TokenKind;
use crate::header::{
    AcceptRange, Allow, HeaderName, HeaderValue, Supported, TokenListHeader, TokenSet,
};
use crate::parser::custom::structured_headers::top_level_comma_entries;
use crate::sip_str::SipStr;
use crate::types::SipHeader;
use lookup_map::LookupSet;

/// RFC 3261 §13.2.1 / §20.5 — the methods the stack accepts, on a message it
/// answers on its own behalf: every method it relays or answers in a dialog
/// ([`super::InDialogMethod`]), plus ACK and CANCEL. Every other method is
/// refused, so a relayed `Allow` names none of them ([`serves_method`]).
pub const B2BUA_ALLOW: &str =
    "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, INFO, REFER, NOTIFY, PRACK, MESSAGE";
/// RFC 3261 §20.37 — the option tags the stack understands, on a message it
/// answers on its own behalf. A request may require of it each of them, bar
/// `100rel` on a re-INVITE, and two this set leaves out: `resource-priority`
/// and, on a session request, `timer` ([`crate::option_tags`]). An option tag
/// obliges whoever advertises it, so a tag no part of this stack exercises is not a member: RFC 4028's `timer`
/// would promise a session refresh nothing here performs, and a withheld
/// extension ([`WITHHELD_OPTION_TAGS`]) one the relay drops.
pub const B2BUA_SUPPORTED: &str = "100rel";
/// RFC 3261 §20.1 — the body types the stack takes, on a message it answers
/// on its own behalf.
pub const B2BUA_ACCEPT: &str = "application/sdp";

/// True iff the stack serves `method`: [`B2BUA_ALLOW`] lists it. Methods
/// compare case-sensitively (RFC 3261 §7.1).
pub fn serves_method(method: &str) -> bool {
    B2BUA_ALLOW.split(',').map(crate::whitespace::trim).any(|served| served == method)
}

/// True iff the stack withholds the extension option tag `tag` names
/// ([`WITHHELD_OPTION_TAGS`]), case-insensitively (§7.3.1).
pub fn withholds_option_tag(tag: &str) -> bool {
    WITHHELD_OPTION_TAGS.iter().any(|withheld| withheld.eq_ignore_ascii_case(tag))
}

/// One face's advertised capabilities. Immutable; narrow with
/// [`without_option_tag`](Self::without_option_tag).
///
/// Per half, three statements: `None` carries no line; `Some` and empty
/// renders a value-less line (§20.5: "accepts no methods"; §20.37: no option
/// tags understood); `Some` and populated states the set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySet {
    allow: Option<Allow>,
    supported: Option<Supported>,
    accept: Option<Vec<AcceptRange>>,
}

impl CapabilitySet {
    /// The set stating exactly `allow` and `supported`, and no `Accept`.
    pub fn new(allow: Allow, supported: Supported) -> Self {
        Self { allow: Some(allow), supported: Some(supported), accept: None }
    }

    /// The set stating each half as given: `None` carries no line.
    pub fn stating(
        allow: Option<Allow>,
        supported: Option<Supported>,
        accept: Option<Vec<AcceptRange>>,
    ) -> Self {
        Self { allow, supported, accept }
    }

    /// The set that carries no line at all — what a face states when nothing
    /// was declared for it and nothing was received to relay.
    pub fn silent() -> Self {
        Self { allow: None, supported: None, accept: None }
    }

    /// The accepted-method set rendered into `Allow`, where stated.
    pub fn allow(&self) -> Option<&Allow> {
        self.allow.as_ref()
    }

    /// The option-tag set rendered into `Supported`, where stated.
    pub fn supported(&self) -> Option<&Supported> {
        self.supported.as_ref()
    }

    /// The media ranges rendered into `Accept`, where stated.
    pub fn accept(&self) -> Option<&[AcceptRange]> {
        self.accept.as_deref()
    }

    /// This set without option tag `tag` (case-insensitive), for a face that
    /// must not claim an extension it never exercised — e.g. `100rel` toward a
    /// peer that saw no reliable provisional from us. The other halves are
    /// untouched; a `Supported` this set does not state stays unstated.
    pub fn without_option_tag(&self, tag: &str) -> Self {
        Self {
            allow: self.allow.clone(),
            supported: self.supported.clone().map(|s| s.without(tag)),
            accept: self.accept.clone(),
        }
    }

    /// This set as a message that withholds the option tags `withheld`
    /// (case-insensitive) states it: `Supported` less those tags, and no line
    /// where it named some and is left naming none. An unstated or empty half
    /// stays as it is.
    pub fn withholding(&self, withheld: &[String]) -> Self {
        let kept = |tag: &str| !withheld.iter().any(|w| w.eq_ignore_ascii_case(tag));
        Self {
            supported: self.supported.as_ref().and_then(|s| narrowed(s, kept)),
            allow: self.allow.clone(),
            accept: self.accept.clone(),
        }
    }

    /// This set naming option tag `tag` too, last, for a face that serves an
    /// extension the stack's own set leaves out. A `Supported` this set does
    /// not state stays unstated.
    pub fn with_option_tag(self, tag: &str) -> Self {
        Self { supported: self.supported.map(|s| s.with(tag)), ..self }
    }

    /// The advertisement `received` states: per half, exactly what its lines
    /// state, read as one set (§7.3.1), and NO line where it carries none. A
    /// back-to-back UA states it [`served`](Self::served).
    pub fn relayed(received: &[SipHeader]) -> Self {
        Self {
            allow: line_value::<Allow>(received),
            supported: line_value::<Supported>(received),
            accept: accept_value(received),
        }
    }

    /// This set as a back-to-back UA may state it, being the generating UA
    /// of what it relays (RFC 3261 §20.5, §20.37): `Allow` less the methods
    /// the stack refuses ([`serves_method`]), `Supported` less the tags it
    /// withholds ([`withholds_option_tag`]), each in the order stated. A half
    /// that named something and is left naming nothing carries no line; an
    /// unstated or empty half and `Accept` stay as they are.
    pub fn served(&self) -> Self {
        Self {
            allow: self.allow.as_ref().and_then(|a| narrowed(a, serves_method)),
            supported: self
                .supported
                .as_ref()
                .and_then(|s| narrowed(s, |t| !withholds_option_tag(t))),
            accept: self.accept.clone(),
        }
    }

    /// What this set states that the stack does not serve, in order: the
    /// methods of its `Allow` the stack refuses, then the tags of its
    /// `Supported` the stack withholds. A set declared as the stack's own
    /// advertisement must state none ([`served`](Self::served)).
    pub fn unserved(&self) -> Vec<String> {
        let methods = self.allow.iter().flat_map(|a| a.iter()).filter(|m| !serves_method(m));
        let tags = self.supported.iter().flat_map(|s| s.iter()).filter(|t| withholds_option_tag(t));
        methods.chain(tags).map(str::to_string).collect()
    }

    /// The header lines this set states, `Allow` then `Supported` then
    /// `Accept`, as draft entries a rule can stamp on a message it mints. A
    /// half this set does not state contributes no entry.
    pub fn entries(&self) -> Vec<Entry> {
        let mut out = Vec::with_capacity(3);
        if let Some(allow) = &self.allow {
            out.push(Entry::typed(allow.clone()));
        }
        if let Some(supported) = &self.supported {
            out.push(Entry::typed(supported.clone()));
        }
        if let Some(text) = self.accept_text() {
            out.push(Entry::raw(HeaderName::Accept, SipStr::owned(&text)));
        }
        out
    }

    /// The `(name, value)` of every line this set states, in the order
    /// [`entries`](Self::entries) gives — for a mint point that stamps raw
    /// header lines.
    pub fn lines(&self) -> Vec<(HeaderName, String)> {
        let mut out = Vec::with_capacity(3);
        if let Some(text) = self.allow_text() {
            out.push((HeaderName::Allow, text));
        }
        if let Some(text) = self.supported_text() {
            out.push((HeaderName::Supported, text));
        }
        if let Some(text) = self.accept_text() {
            out.push((HeaderName::Accept, text));
        }
        out
    }

    /// The `Allow` header value as it reaches the wire, where stated.
    pub fn allow_text(&self) -> Option<String> {
        self.allow.as_ref().map(HeaderValue::to_wire)
    }

    /// The `Supported` header value as it reaches the wire, where stated.
    pub fn supported_text(&self) -> Option<String> {
        self.supported.as_ref().map(HeaderValue::to_wire)
    }

    /// The `Accept` header value as it reaches the wire, where stated: the
    /// media ranges comma-separated on one line (RFC 3261 §7.3.1).
    pub fn accept_text(&self) -> Option<String> {
        self.accept
            .as_ref()
            .map(|ranges| ranges.iter().map(HeaderValue::to_wire).collect::<Vec<_>>().join(", "))
    }
}

/// The value `received` states for the set-like header `V`, or `None` when it
/// carries no line of that header. Several lines are one set (RFC 3261 §7.3.1),
/// and a line whose value is empty states the empty set — a statement, distinct
/// from carrying no line at all.
fn line_value<V: TokenSet>(received: &[SipHeader]) -> Option<V> {
    let name = V::header_name();
    let lines: Vec<V> = received
        .iter()
        .filter(|h| name.matches(&h.name))
        .filter_map(|h| V::parse(&h.value).ok())
        .collect();
    V::union(lines)
}

/// `set` less the tokens `keeps` refuses, in order: `set` itself where it
/// keeps them all, `None` where it named some and keeps none.
pub(super) fn narrowed<K: TokenKind>(
    set: &TokenListHeader<K>,
    keeps: impl Fn(&str) -> bool,
) -> Option<TokenListHeader<K>> {
    if set.iter().all(&keeps) {
        return Some(set.clone());
    }
    let kept: Vec<&str> = set.iter().filter(|token| keeps(token)).collect();
    (!kept.is_empty()).then(|| TokenListHeader::of(kept))
}

/// The media ranges `received` states across its `Accept` lines, in order,
/// or `None` when it carries no such line. Each comma-separated entry reads on
/// its own (RFC 3261 §7.3.1): one that is not a media range is dropped and the
/// rest stand, a repeat is stated once, and a line stating none contributes
/// none.
fn accept_value(received: &[SipHeader]) -> Option<Vec<AcceptRange>> {
    let name = HeaderName::Accept;
    let mut seen = false;
    let mut ranges: Vec<AcceptRange> = Vec::new();
    let mut stated: LookupSet<String> = LookupSet::new();
    for line in received.iter().filter(|h| name.matches(&h.name)) {
        seen = true;
        for entry in top_level_comma_entries(line.value.as_str()) {
            let Ok(range) = AcceptRange::parse(&line.value.reslice(entry)) else { continue };
            if stated.insert(range.to_wire().to_ascii_lowercase()) {
                ranges.push(range);
            }
        }
    }
    seen.then_some(ranges)
}

/// The stack's own capability set — what a message the stack answers on its
/// own behalf (an out-of-dialog OPTIONS) advertises.
impl Default for CapabilitySet {
    fn default() -> Self {
        Self {
            allow: Some(Allow::of(B2BUA_ALLOW.split(',').map(crate::whitespace::trim))),
            supported: Some(Supported::of(B2BUA_SUPPORTED.split(',').map(crate::whitespace::trim))),
            accept: Some(vec![AcceptRange::new(B2BUA_ACCEPT)]),
        }
    }
}

/// Whether RFC 3261 §20 Tables 2 and 3 admit header `name` on a request of
/// `method`. A "-" cell is "not applicable": the sender MUST NOT place the
/// header there. Only the advertisement family is read (`Allow`, `Supported`,
/// `Accept`, `Accept-Encoding`, `Accept-Language`): an ACK admits none of it,
/// a CANCEL only `Supported`; every other name and method is admitted.
pub fn admitted_on(name: &str, method: &crate::method::Method) -> bool {
    use crate::method::Method;
    let named = |h: HeaderName| h.matches(name);
    let accept_family = named(HeaderName::Accept)
        || named(HeaderName::AcceptEncoding)
        || named(HeaderName::AcceptLanguage);
    let supported = named(HeaderName::Supported);
    if !(accept_family || supported || named(HeaderName::Allow)) {
        return true;
    }
    match method {
        Method::Ack => false,
        Method::Cancel => supported,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default set renders byte for byte as the advertised constants — the
    /// property that makes the node's own OPTIONS answer indistinguishable
    /// from today.
    #[test]
    fn default_set_renders_as_the_advertised_constants() {
        let caps = CapabilitySet::default();
        assert_eq!(caps.allow_text().as_deref(), Some(B2BUA_ALLOW));
        assert_eq!(caps.supported_text().as_deref(), Some(B2BUA_SUPPORTED));
        assert_eq!(caps.accept_text().as_deref(), Some(B2BUA_ACCEPT));
    }

    #[test]
    fn a_declared_set_renders_exactly_its_tokens() {
        let caps = CapabilitySet::new(
            Allow::of(["INVITE", "ACK", "CANCEL", "BYE"]),
            Supported::of(["timer"]),
        );
        assert_eq!(caps.allow_text().as_deref(), Some("INVITE, ACK, CANCEL, BYE"));
        assert_eq!(caps.supported_text().as_deref(), Some("timer"));
        assert_eq!(caps.accept_text(), None);
    }

    #[test]
    fn narrowing_drops_the_option_tag_case_insensitively_and_keeps_allow() {
        let caps = CapabilitySet::new(Allow::of(["INVITE"]), Supported::of(["100rel", "timer"]))
            .without_option_tag("100REL");
        assert_eq!(caps.supported_text().as_deref(), Some("timer"));
        assert_eq!(caps.allow_text().as_deref(), Some("INVITE"));
        let caps = CapabilitySet::default().without_option_tag("100REL");
        assert_eq!(caps.supported_text().as_deref(), Some(""));
        assert_eq!(caps.allow_text().as_deref(), Some(B2BUA_ALLOW));
        assert_eq!(CapabilitySet::silent().without_option_tag("100rel"), CapabilitySet::silent());
    }

    /// A withhold that empties `Supported` leaves no line, where one the set
    /// states empty stays the empty set.
    #[test]
    fn withholding_states_no_line_for_a_set_it_empties() {
        let withheld = ["100REL".to_string()];
        let stating = |tags: &[&str]| {
            CapabilitySet::new(Allow::of(["INVITE"]), Supported::of(tags.iter().copied()))
                .withholding(&withheld)
        };
        assert_eq!(stating(&["100rel", "timer"]).supported_text().as_deref(), Some("timer"));
        assert_eq!(stating(&["100rel"]).supported_text(), None);
        assert_eq!(stating(&["100rel"]).allow_text().as_deref(), Some("INVITE"));
        assert_eq!(stating(&[]).supported_text().as_deref(), Some(""));
    }

    /// The set is the barrier: a declared token carrying CRLF is dropped rather
    /// than rendered, so it cannot become a header line of its own.
    #[test]
    fn a_declared_token_that_is_not_a_token_never_renders() {
        let caps = CapabilitySet::new(
            Allow::of(["INVITE", "ACK\r\nX-Evil: injected"]),
            Supported::of(["timer;q=1"]),
        );
        assert_eq!(caps.allow_text().as_deref(), Some("INVITE"));
        assert_eq!(caps.supported_text().as_deref(), Some(""));
    }

    /// An empty half advertises the empty set — a value-less line, not the
    /// stack default and not an omitted header — and a `None` half omits it.
    #[test]
    fn an_empty_half_renders_as_no_tokens_and_an_absent_half_renders_nothing() {
        let caps = CapabilitySet::new(Allow::empty(), Supported::of(["timer"]));
        assert_eq!(caps.allow_text().as_deref(), Some(""));
        assert_eq!(caps.supported_text().as_deref(), Some("timer"));
        assert_eq!(caps.entries().len(), 2);
        assert!(CapabilitySet::silent().entries().is_empty());
        assert!(CapabilitySet::silent().lines().is_empty());
    }

    fn received(lines: &[(&str, &str)]) -> Vec<SipHeader> {
        lines
            .iter()
            .map(|(name, value)| SipHeader {
                name: crate::sip_str::SipStr::owned(name),
                value: crate::sip_str::SipStr::owned(value),
            })
            .collect()
    }

    /// A relayed set is the peer's, token for token: nothing of the stack's own
    /// is added to the methods, and an extension is claimed only where the
    /// peer claimed it.
    #[test]
    fn a_relayed_set_is_the_peer_tokens_and_nothing_more() {
        let caps = CapabilitySet::relayed(&received(&[
            ("Allow", "INVITE, ACK, BYE, MESSAGE"),
            ("Supported", "path"),
            ("Accept", "application/sdp, application/isup, application/xml"),
        ]));
        assert_eq!(caps.allow_text().as_deref(), Some("INVITE, ACK, BYE, MESSAGE"));
        assert_eq!(caps.supported_text().as_deref(), Some("path"));
        assert_eq!(
            caps.accept_text().as_deref(),
            Some("application/sdp, application/isup, application/xml")
        );
    }

    /// A half the peer never advertised is not stated: silence is relayed as
    /// silence, never as the stack's own set.
    #[test]
    fn a_half_the_peer_never_sent_carries_no_line() {
        let caps = CapabilitySet::relayed(&received(&[("Supported", "100rel")]));
        assert_eq!(caps.allow(), None);
        assert_eq!(caps.supported_text().as_deref(), Some("100rel"));
        assert_eq!(caps.accept(), None);
        assert_eq!(CapabilitySet::relayed(&[]), CapabilitySet::silent());
    }

    /// Compact and repeated lines are the same set (RFC 3261 §7.3.1/§7.3.3),
    /// and an empty line states the empty set rather than nothing.
    #[test]
    fn repeated_and_empty_lines_read_as_one_set() {
        let caps = CapabilitySet::relayed(&received(&[("Supported", "timer"), ("k", "replaces")]));
        assert_eq!(caps.supported_text().as_deref(), Some("timer, replaces"));

        let none = CapabilitySet::relayed(&received(&[("Supported", "")]));
        assert_eq!(none.supported_text().as_deref(), Some(""));
    }

    /// Several `Accept` lines are one list, a space-free spelling reads the
    /// same ranges, a repeated range is stated once, and an entry that is not
    /// a media range (a trailing comma) drops alone, never the line.
    #[test]
    fn accept_lines_read_as_one_list_of_media_ranges() {
        let caps = CapabilitySet::relayed(&received(&[
            ("Accept", "application/sdp,application/isup,"),
            ("Accept", "application/xml;q=0.5, application/sdp"),
        ]));
        assert_eq!(
            caps.accept_text().as_deref(),
            Some("application/sdp, application/isup, application/xml;q=0.5")
        );
        let empty = CapabilitySet::relayed(&received(&[("Accept", "")]));
        assert_eq!(empty.accept_text().as_deref(), Some(""));
    }

    /// `B2BUA_ALLOW` lists exactly the methods the stack relays or answers in a
    /// dialog, plus ACK and CANCEL, and no other.
    #[test]
    fn the_stack_allows_exactly_the_methods_it_serves() {
        let listed: Vec<&str> = B2BUA_ALLOW.split(',').map(crate::whitespace::trim).collect();
        for token in crate::method::Method::NATIVE_TOKENS {
            let method: crate::method::Method = token.parse().expect("a native token parses");
            let served = super::super::InDialogMethod::try_from(&method).is_ok()
                || matches!(method, crate::method::Method::Ack | crate::method::Method::Cancel);
            assert_eq!(listed.contains(&token), served, "{token}");
            assert_eq!(serves_method(token), served, "{token}");
        }
        assert!(listed.iter().all(|m| crate::method::Method::NATIVE_TOKENS.contains(m)));
        assert!(!serves_method("message"), "methods compare case-sensitively (RFC 3261 §7.1)");
    }

    /// Served, a set keeps the peer's order and spelling of what it keeps:
    /// `Allow` loses the methods the stack refuses, `Supported` the withheld
    /// tags, `Accept` nothing.
    #[test]
    fn a_served_set_drops_unserved_methods_and_withheld_tags_in_order() {
        let caps = CapabilitySet::relayed(&received(&[
            ("Allow", "SUBSCRIBE, INVITE, ACK, PUBLISH, BYE, MESSAGE"),
            ("Supported", "Replaces, timer, 100rel"),
            ("Accept", "application/sdp"),
        ]))
        .served();
        assert_eq!(caps.allow_text().as_deref(), Some("INVITE, ACK, BYE, MESSAGE"));
        assert_eq!(caps.supported_text().as_deref(), Some("timer, 100rel"));
        assert_eq!(caps.accept_text().as_deref(), Some("application/sdp"));
    }

    /// A half the narrowing empties carries no line; a half the peer stated
    /// empty, or never stated, stays as it was.
    #[test]
    fn a_served_half_left_naming_nothing_carries_no_line() {
        let emptied =
            CapabilitySet::relayed(&received(&[("Allow", "SUBSCRIBE"), ("k", "replaces")]))
                .served();
        assert_eq!(emptied, CapabilitySet::silent());
        let stated_empty =
            CapabilitySet::relayed(&received(&[("Allow", ""), ("Supported", "")])).served();
        assert_eq!(stated_empty.allow_text().as_deref(), Some(""));
        assert_eq!(stated_empty.supported_text().as_deref(), Some(""));
        assert_eq!(CapabilitySet::silent().served(), CapabilitySet::silent());
    }

    /// A set names what the stack does not serve in the order it states it,
    /// methods first; the stack's own set names nothing.
    #[test]
    fn the_unserved_entries_of_a_set_are_named_in_order() {
        let caps = CapabilitySet::new(
            Allow::of(["INVITE", "SUBSCRIBE", "BYE", "PUBLISH"]),
            Supported::of(["timer", "Replaces"]),
        );
        assert_eq!(caps.unserved(), ["SUBSCRIBE", "PUBLISH", "Replaces"]);
        assert!(CapabilitySet::default().unserved().is_empty());
        assert!(CapabilitySet::silent().unserved().is_empty());
    }

    #[test]
    fn entries_carry_allow_then_supported_then_accept() {
        let caps = CapabilitySet::default();
        let entries = caps.entries();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].is(&HeaderName::Allow));
        assert!(entries[1].is(&HeaderName::Supported));
        assert!(entries[2].is(&HeaderName::Accept));
        assert_eq!(entries[0].text().as_str(), B2BUA_ALLOW);
        assert_eq!(entries[1].text().as_str(), B2BUA_SUPPORTED);
        assert_eq!(entries[2].text().as_str(), B2BUA_ACCEPT);
    }

    /// RFC 3261 §20 Tables 2 and 3: an ACK admits no Allow, Supported or
    /// Accept family header; a CANCEL admits Supported alone; an INVITE all.
    #[test]
    fn the_rfc_tables_bound_the_advertisement_family_on_requests() {
        use crate::method::Method;
        for name in ["Allow", "Supported", "Accept", "Accept-Encoding", "accept-language"] {
            assert!(!admitted_on(name, &Method::Ack), "{name} on ACK");
            assert!(admitted_on(name, &Method::Invite), "{name} on INVITE");
        }
        assert!(admitted_on("Supported", &Method::Cancel));
        assert!(!admitted_on("Allow", &Method::Cancel));
        assert!(!admitted_on("Accept", &Method::Cancel));
        assert!(admitted_on("Allow-Events", &Method::Ack), "not in the RFC 3261 tables");
        assert!(admitted_on("User-Agent", &Method::Ack));
    }
}
