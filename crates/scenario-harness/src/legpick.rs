//! R-URI leg-picker — the shared multi-callee routing primitive.
//!
//! When several callee-side UAs of ONE call share a single bound socket (the
//! B2BUA egresses every callee leg to one ROUTE target, so Bob / Charlie / David
//! all land on one address), something has to say *which logical receiver owns a
//! freshly-arrived out-of-dialog leg*. That decision is the [`LegPicker`]: a
//! pure function of a [`LegInfo`] view over the raw datagram, returning the label
//! (the logical agent's routing key) that should own the leg.
//!
//! This lives in `scenario-harness` — the shared home — so BOTH consumers use
//! the one mechanism: the functional/e2e [`crate::agent::Harness`] multi-callee
//! facility (`callee_group`, which dispatches inbound INVITEs to distinct
//! logical [`Agent`](crate::Agent)s by this picker) and the load generator's
//! socket mux (`loadgen::mux`, which uses it as its second demux tier once the
//! per-call correlation token has already selected the call instance). Neither
//! re-implements a bespoke picker.
//!
//! The picker owns *no* SIP state — the scenario owns the meaning of the fields.
//! [`prefix_leg_picker`] is the ready-made policy (longest R-URI-user prefix);
//! a scenario can supply any `Fn(&LegInfo) -> String` for a custom key (To-user,
//! `X-Api-Call`, …).

use std::sync::Arc;

use sip_message::header::{HeaderValue, NameAddr, To, Uri};
use sip_message::sip_str::SipStr;
use sip_message::{sniff, Method};

/// A read-only view of an inbound datagram handed to a [`LegPicker`]. It exists
/// purely so a scenario can disambiguate which of its receivers should own a new
/// leg, keying on whatever it likes (R-URI, To, `X-Api-Call`, a custom header) —
/// the picker, not this view, owns the meaning of these fields.
pub struct LegInfo<'a> {
    raw: &'a [u8],
}

impl<'a> LegInfo<'a> {
    /// View the raw datagram bytes for picking. The bytes are borrowed — the
    /// view never owns or mutates them.
    pub fn new(raw: &'a [u8]) -> Self {
        Self { raw }
    }

    /// The raw datagram bytes.
    pub fn raw(&self) -> &[u8] {
        self.raw
    }
    /// Value of header `name` (case-insensitive), or `None`.
    pub fn header(&self, name: &str) -> Option<String> {
        sniff::header_value(self.raw, name)
    }
    /// The Request-URI (the full 2nd token of the request line).
    pub fn ruri(&self) -> Option<String> {
        sniff::request_uri(self.raw)
    }
    /// The request method (first token of the start line), or `None` for a
    /// response — lets a dispatcher tell an out-of-dialog INVITE (which the
    /// picker routes) from an in-dialog request or a response (which follow the
    /// dialog's owner).
    pub fn method(&self) -> Option<String> {
        sniff::req_method(self.raw)
    }
    /// The Request-URI user ([`named_user`]: `dave` from `sip:dave@host`,
    /// `+15550100` from `tel:+15550100;phone-context=+1`).
    pub fn ruri_user(&self) -> Option<String> {
        let ruri = self.ruri()?;
        named_user(&Uri::parse(&SipStr::owned(&ruri)).ok()?)
    }
    /// Whether this leg is a dialog-CREATING (out-of-dialog) INVITE — method
    /// INVITE with a tag-less To (RFC 3261 §12.1). The test every dispatcher
    /// applies before assigning a new leg to a receiver.
    pub fn is_initial_invite(&self) -> bool {
        let is_invite = self.method().is_some_and(|m| Method::from_wire(&m) == Method::Invite);
        let tagged = self
            .header("to")
            .or_else(|| self.header("t"))
            .and_then(|to| To::parse(&SipStr::owned(&to)).ok())
            .is_some_and(|to| to.tag().is_some());
        is_invite && !tagged
    }

    /// The To header's user ([`named_user`]).
    pub fn to_user(&self) -> Option<String> {
        let to = self.header("to").or_else(|| self.header("t"))?;
        named_user(NameAddr::parse(&SipStr::owned(&to)).ok()?.uri())
    }
}

/// The user `uri` names: a sip URI's user part, or a tel URI's
/// telephone-subscriber without its parameters (RFC 3966 §3); `None` where
/// it names none.
fn named_user(uri: &Uri) -> Option<String> {
    let user = match uri.scheme().eq_ignore_ascii_case("tel") {
        true => uri.host().split(';').next().unwrap_or_default(),
        false => uri.user()?,
    };
    (!user.is_empty()).then(|| user.to_string())
}

/// A scenario-owned callback that picks which receiver (by its label) should own
/// a freshly-arrived leg when **more than one** receiver shares a single socket
/// for the same call. Returning a label that matches no receiver drops the leg
/// as a no-route orphan (observable, never mis-delivered).
///
/// Contract: the picker may be called while the dispatcher holds a lock, so it
/// MUST be pure-ish — it must not re-enter the dispatcher. A panic is contained
/// (the leg becomes a no-route orphan), not propagated.
pub type LegPicker = Arc<dyn Fn(&LegInfo) -> String + Send + Sync>;

/// A ready-made prefix-matching [`LegPicker`] — the leg-demux tier for the
/// several callee legs of ONE call that share a single socket (bob1 / bob2 /
/// charlie, "distinguished by prefix"; or their distinct R-URI user digits in a
/// transfer).
///
/// It returns the label whose value is the **longest prefix of the leg's
/// Request-URI user-part**. The egress addresses each callee by a distinct
/// user-part (`sip:bob2@…`, `sip:charlie@…`, or the transfer's per-role digits),
/// so the user-part names the leg; a per-call suffix (`bob2-<tag>`) still routes
/// by its label prefix, and longest-match keeps `bob` vs `bob2` (or `bob1` vs
/// `bob10`) unambiguous.
///
/// A leg whose R-URI user prefixes NONE of `labels` yields `""` — the caller
/// counts it a no-route orphan (observable, never mis-delivered).
pub fn prefix_leg_picker(labels: impl IntoIterator<Item = impl Into<String>>) -> LegPicker {
    labelled_prefix_leg_picker(labels.into_iter().map(|l| {
        let l = l.into();
        (l.clone(), l)
    }))
}

/// A [`prefix_leg_picker`] whose prefixes carry an EXPLICIT label — `entries`
/// are `(ruri_prefix, label)` pairs, so a leg's on-wire routing key need not
/// equal the receiver that owns it. That is the general case: an open-registry
/// load shape's callee legs arrive under **number-plan digits** (`+1555…`,
/// `9007…`), never under the agent name, and several prefixes may select ONE
/// leg (a callee reachable under more than one number form).
///
/// The label of the **longest matching prefix** wins (nested number forms —
/// a full transfer number vs its `9001100100…` sibling prefix — stay
/// unambiguous, the same rule `callee_group` applies); a duplicate prefix
/// resolves to the first declared. No matching prefix yields `""` — the caller
/// counts it a no-route orphan.
pub fn labelled_prefix_leg_picker(
    entries: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
) -> LegPicker {
    labelled_prefix_leg_picker_defaulting(entries, Option::<String>::None)
}

/// A [`labelled_prefix_leg_picker`] with a fallback for a **userless** leg — an
/// initial INVITE whose Request-URI carries no user-part (`sip:host:port`).
///
/// A B2BUA originates its *primary* callee leg from its own routing config, so
/// that leg's R-URI is the bare route target (`sip:192.168.60.20:6001`) — it
/// does NOT copy a user-part the way a transfer (Refer-To → `sip:charlie@…`) or
/// a reroute (`new_ruri` → `sip:bob2@…`) does. Such a leg prefix-matches nothing
/// and would orphan; instead it routes to `default_label` (the primary leg's
/// role). A leg WITH a user-part that matches no prefix still orphans (`""`) —
/// that is a genuine mis-route, kept observable. `None` restores the strict
/// "no prefix ⇒ orphan" behaviour.
pub fn labelled_prefix_leg_picker_defaulting(
    entries: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    default_label: Option<impl Into<String>>,
) -> LegPicker {
    let entries: Vec<(String, String)> =
        entries.into_iter().map(|(p, l)| (p.into(), l.into())).collect();
    let default_label = default_label.map(Into::into);
    Arc::new(move |leg: &LegInfo| {
        // A userless R-URI (no user-part) is the SUT's default route target —
        // the primary callee leg. Only initial INVITEs reach a picker, so a
        // `None` here is always "userless", never "a response with no R-URI".
        let Some(user) = leg.ruri_user() else {
            return default_label.clone().unwrap_or_default();
        };
        let mut best: Option<&(String, String)> = None;
        for entry in &entries {
            if user.starts_with(entry.0.as_str()) && best.is_none_or(|b| entry.0.len() > b.0.len())
            {
                best = Some(entry);
            }
        }
        best.map(|(_, label)| label.clone()).unwrap_or_default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An INVITE with a specific Request-URI (+ matching To), for the leg-picker
    /// tests — a picker is handed a `LegInfo` over exactly these bytes.
    fn invite_ruri(ruri: &str) -> Vec<u8> {
        format!(
            "INVITE {ruri} SIP/2.0\r\nMax-Forwards: 70\r\nContact: <sip:fixture@192.0.2.99>\r\nCall-ID: c1@h\r\nTo: <{ruri}>\r\n\
             From: <sip:a@h>;tag=1\r\nCSeq: 1 INVITE\r\n\r\n"
        )
        .into_bytes()
    }

    /// The picker routes each shared-socket leg to the receiver whose label is
    /// the LONGEST prefix of the R-URI user — bob / bob2 / charlie on one port,
    /// including a per-call-suffixed user, with longest-match resolving
    /// bob-vs-bob2; an unknown user (or a response with no R-URI) is a
    /// no-route (`""`).
    #[test]
    fn prefix_leg_picker_routes_by_longest_ruri_user_prefix() {
        let pick = prefix_leg_picker(["bob", "bob2", "charlie"]);
        let route = |ruri: &str| {
            let raw = invite_ruri(ruri);
            pick(&LegInfo::new(raw.as_slice()))
        };

        assert_eq!(route("sip:bob@10.0.0.1:5070"), "bob");
        // "bob2" is prefixed by both "bob" and "bob2" → longest wins.
        assert_eq!(route("sip:bob2@10.0.0.1:5070"), "bob2");
        assert_eq!(route("sip:charlie@10.0.0.1:5070"), "charlie");
        // A per-call suffix on the user still routes by its label prefix.
        assert_eq!(route("sip:bob2-lg99@10.0.0.1:5070"), "bob2");
        assert_eq!(route("sip:charlie.7f3a@10.0.0.1:5070"), "charlie");
        // No label prefixes the user → no route (a no_route orphan at the caller).
        assert_eq!(route("sip:dave@10.0.0.1:5070"), "");
        // A response (no Request-URI) is a no-route, never a panic.
        assert_eq!(pick(&LegInfo::new(&b"SIP/2.0 200 OK\r\n\r\n"[..])), "");
    }

    /// Longest-match disambiguates labels that are prefixes of each other even
    /// when the shorter also matches (`bob1` vs `bob10`).
    #[test]
    fn prefix_leg_picker_longest_match_disambiguates_numeric_siblings() {
        let pick = prefix_leg_picker(["bob1", "bob10"]);
        let route = |ruri: &str| {
            let raw = invite_ruri(ruri);
            pick(&LegInfo::new(raw.as_slice()))
        };
        assert_eq!(route("sip:bob10@h"), "bob10");
        assert_eq!(route("sip:bob1@h"), "bob1");
        assert_eq!(route("sip:bob10x@h"), "bob10");
    }

    /// The labelled picker routes number-plan prefixes to their ROLE: the leg's
    /// on-wire key (`+1555…`, `9007…`) never
    /// contains the receiver's name, several prefixes select one leg, and the
    /// longest matching prefix beats a nested sibling (a transfer
    /// target vs its `9001100100…` prefix).
    #[test]
    fn labelled_prefix_leg_picker_routes_number_prefixes_to_roles() {
        let pick = labelled_prefix_leg_picker([
            // The routed callee is reachable under TWO number forms.
            ("+1555", "bob"),
            ("9005", "bob"),
            // The MRF resource digits.
            ("9007", "mrf"),
            // Nested by construction: the full transfer number must beat its
            // sibling prefix.
            ("9001100100", "charlie"),
            ("9001100100555000111", "xfer"),
        ]);
        let route = |ruri: &str| {
            let raw = invite_ruri(ruri);
            pick(&LegInfo::new(raw.as_slice()))
        };

        assert_eq!(route("sip:+15550101234@10.0.0.1:5070"), "bob");
        assert_eq!(route("sip:900512345@10.0.0.1:5070"), "bob");
        assert_eq!(route("sip:90072@10.0.0.1:5070"), "mrf");
        assert_eq!(route("sip:900110010099@10.0.0.1:5070"), "charlie");
        // Longest matching prefix wins across legs, not first-declared.
        assert_eq!(route("sip:9001100100555000111@10.0.0.1:5070"), "xfer");
        // No prefix matches → no route (a no_route orphan at the caller).
        assert_eq!(route("sip:999@10.0.0.1:5070"), "");
    }

    /// A userless leg (`sip:host:port` — the SUT's primary-leg default route
    /// target) routes to the default label, while a leg with a user-part that
    /// matches no prefix still orphans (a genuine mis-route). This is the refer
    /// bug: the b2bua's initial bob leg arrives userless and must not orphan.
    #[test]
    fn labelled_prefix_leg_picker_defaulting_routes_userless_to_default() {
        let pick = labelled_prefix_leg_picker_defaulting(
            [("bob", "bob"), ("charlie", "charlie")],
            Some("bob"),
        );
        let route = |ruri: &str| {
            let raw = invite_ruri(ruri);
            pick(&LegInfo::new(raw.as_slice()))
        };

        // The SUT's userless primary b-leg → the default (primary) role.
        assert_eq!(route("sip:192.168.60.20:6001"), "bob");
        // A distinguishing user-part still wins by prefix.
        assert_eq!(route("sip:charlie@192.168.60.20:6001"), "charlie");
        assert_eq!(route("sip:bob@192.168.60.20:6001"), "bob");
        // A user-part matching NO prefix stays an observable orphan.
        assert_eq!(route("sip:dave@192.168.60.20:6001"), "");
        // `None` default restores strict orphan-on-userless.
        let strict =
            labelled_prefix_leg_picker_defaulting([("bob", "bob")], Option::<String>::None);
        assert_eq!(strict(&LegInfo::new(invite_ruri("sip:h:6001").as_slice())), "");
    }

    /// `to_user` / `header` read the header block (name-addr and bare-URI To),
    /// the shape the load mux's To-user correlation relies on.
    #[test]
    fn leginfo_reads_to_user_and_headers() {
        let raw = invite_ruri("sip:charlie@10.0.0.1:5070");
        let leg = LegInfo::new(raw.as_slice());
        assert_eq!(leg.to_user().as_deref(), Some("charlie"));
        assert_eq!(leg.ruri_user().as_deref(), Some("charlie"));
        assert_eq!(leg.header("call-id").as_deref(), Some("c1@h"));
    }

    /// A tel Request-URI and To name their subscriber, so a tel leg is
    /// picked by its number as a sip one is.
    #[test]
    fn a_tel_leg_names_its_subscriber_to_the_picker() {
        let raw = invite_ruri("tel:5550100;phone-context=+1");
        let leg = LegInfo::new(raw.as_slice());
        assert_eq!(leg.ruri_user().as_deref(), Some("5550100"));
        assert_eq!(leg.to_user().as_deref(), Some("5550100"));
        let pick = prefix_leg_picker(["555", "5550"]);
        assert_eq!(pick(&leg), "5550");
    }
}
