//! The rule registry. A rule is declared once, in its family's module, by a
//! `rules!` table row: its wire token, its RFC clause and one-line contract,
//! and the body that decides it. [`RuleId`], [`RuleId::ALL`],
//! [`RuleId::RELAYABLE`] and [`all_rules`](crate::all_rules) are read off
//! those tables; nothing else lists the rules. [`DEACTIVATED`] is the one
//! place a declared rule is switched off, with why.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::rules::{Obligation, FAMILIES};

/// A rule an adapter can run, named by its kebab-case wire token (the pivot
/// vocabulary, §11.1). CLOSED: only a family's `rules!` table declares one,
/// so every id has a body. Ordered by token.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(&'static str);

/// One declared rule: its id, whether a copy of its offence can be relayed
/// onward, whether it judges one message alone, whether its offence lies in
/// the session descriptions alone, and its body.
pub struct Rule {
    pub id: RuleId,
    pub relayable: bool,
    /// The rule's occasion is one message, decided on that message's own
    /// bytes: its decision reads no other message of the view, so a view that
    /// lacks a message of the dialog or transaction still decides it. Only
    /// its relay mark ([`Finding::relayed`](crate::Finding::relayed)) may
    /// read the rest of the view.
    pub one_message: bool,
    /// The rule judges the lines of the session descriptions (RFC 3264) a
    /// dialog carries: the anchor's description alone, or the anchor's
    /// against a counterpart (the offer it answers, or the sender's earlier
    /// descriptions). A back-to-back user agent that relays a description
    /// unchanged repeats the anchor's half on its other leg; the counterpart's
    /// half is that leg's own, and the finding's words are what show it the
    /// same, each such rule's detail naming its counterpart.
    pub description_borne: bool,
    pub body: &'static dyn Obligation,
}

/// A declared rule no adapter runs: the wire cannot tell its occasion from
/// behaviour the RFC allows, so a finding of it would charge a compliant
/// element. Its body and unit tests stay; the live audit has no row for it
/// and the census no tally.
pub struct Deactivated {
    pub id: RuleId,
    /// Why the wire cannot decide it, in the RFC's terms.
    pub why: &'static str,
}

/// Every deactivated rule, by token.
pub const DEACTIVATED: &[Deactivated] = &[
    Deactivated {
        id: RuleId::C0PortNonZero,
        why: "port 0 rejects, removes or disables a stream whatever its connection address says \
              (RFC 3264 §5.1, §6, §8.2), and a capability description has it beside an \
              arbitrary address (§9); only an initial offer that does not know its address yet \
              may not use it (§8.4), and the wire does not show that this is why the address \
              is unspecified",
    },
    Deactivated {
        id: RuleId::NoTarget404,
        why: "a proxy that finds no target answers 404 (RFC 3261 §16.3), but an element that \
              rejects a request it did not forward may be a UAS or a B2BUA, which answer any \
              final: the wire does not show that no target was found",
    },
    Deactivated {
        id: RuleId::TagConsistency,
        why: "a final under a To-tag none of the transaction's provisionals carried may be the \
              final of another early dialog (RFC 3261 §12.1, §13.2.2.4) as well as that of a \
              UAS that changed its tag: the wire does not tell them apart",
    },
    Deactivated {
        id: RuleId::UnmatchedPrackProxied,
        why: "a proxy forwards a PRACK it holds no reliable provisional for (RFC 3262 §3), but \
              an element that answers one itself may be a UAS or a B2BUA, which do: the wire \
              does not show which it is",
    },
];

impl RuleId {
    /// The id a `rules!` row declares. Crate-private: an id exists only
    /// where a table declares it.
    pub(crate) const fn declare(token: &'static str) -> RuleId {
        RuleId(token)
    }

    /// Every declared rule, by token.
    pub const ALL: &'static [RuleId] = &ALL;

    /// The pivot §11.1 wire contract: the rules a pivot document may state,
    /// which is every declared rule, the deactivated ones included.
    pub const WIRE: &'static [RuleId] = RuleId::ALL;

    /// Every rule the adapters run, in [`RuleId::ALL`] order: the declared
    /// rules but the [`DEACTIVATED`] ones.
    pub fn active() -> impl Iterator<Item = RuleId> {
        RuleId::ALL.iter().copied().filter(|id| id.deactivated().is_none())
    }

    /// Why the rule is deactivated, or `None` where the adapters run it.
    pub fn deactivated(self) -> Option<&'static str> {
        DEACTIVATED.iter().find(|d| d.id == self).map(|d| d.why)
    }

    /// The rules whose offence the anchor message carries in its own content,
    /// so a hop that forwards the message unchanged forwards the violation: a
    /// copy of one can be RELAYED ONWARD rather than originated (pivot §11.1).
    pub const RELAYABLE: &'static [RuleId] = &RELAYABLE;

    /// The rule's wire token.
    pub fn token(self) -> &'static str {
        self.0
    }

    /// The rule's declaration.
    pub fn rule(self) -> &'static Rule {
        FAMILIES
            .iter()
            .flat_map(|family| family.iter())
            .find(|rule| rule.id == self)
            .expect("every RuleId is declared by a family table")
    }
}

/// Declares a family's rules: one row per rule, its doc line the RFC clause
/// and contract, `Name = "token"` naming both the `RuleId` constant and the
/// unit-struct body in scope, then its flags: `, relayable` where a forwarded
/// copy carries the offence, `, one_message` where the rule reads one message
/// alone ([`Rule::one_message`]), `, description_borne` where the offence lies
/// in the session descriptions alone ([`Rule::description_borne`]). An unknown
/// flag fails the build. Expands to the `RuleId` constants and the family's
/// `RULES`.
macro_rules! rules {
    ($( $(#[doc = $doc:literal])+ $id:ident = $token:literal $(, $flag:ident)*; )+) => {
        #[allow(non_upper_case_globals)]
        impl $crate::RuleId {
            $( $(#[doc = $doc])+ pub const $id: $crate::RuleId = $crate::RuleId::declare($token); )+
        }

        /// This family's rules, as the registry reads them.
        pub(crate) const RULES: &[$crate::registry::Rule] = &[$(
            $crate::registry::Rule {
                id: $crate::RuleId::$id,
                relayable: $crate::registry::rules!(@flag relayable; $($flag)*),
                one_message: $crate::registry::rules!(@flag one_message; $($flag)*),
                description_borne: $crate::registry::rules!(@flag description_borne; $($flag)*),
                body: &$id,
            },
        )+];
    };
    (@flag $want:ident;) => { false };
    (@flag relayable; relayable $($rest:ident)*) => { true };
    (@flag one_message; one_message $($rest:ident)*) => { true };
    (@flag description_borne; description_borne $($rest:ident)*) => { true };
    (@flag $want:ident; relayable $($rest:ident)*) => {
        $crate::registry::rules!(@flag $want; $($rest)*)
    };
    (@flag $want:ident; one_message $($rest:ident)*) => {
        $crate::registry::rules!(@flag $want; $($rest)*)
    };
    (@flag $want:ident; description_borne $($rest:ident)*) => {
        $crate::registry::rules!(@flag $want; $($rest)*)
    };
}
pub(crate) use rules;

const COUNT: usize = count(false);
const RELAYABLE_COUNT: usize = count(true);
const ALL: [RuleId; COUNT] = sorted(false);
const RELAYABLE: [RuleId; RELAYABLE_COUNT] = sorted(true);
const TOKENS: [&str; COUNT] = tokens();

const fn count(relayable_only: bool) -> usize {
    let (mut n, mut f) = (0, 0);
    while f < FAMILIES.len() {
        let mut r = 0;
        while r < FAMILIES[f].len() {
            if !relayable_only || FAMILIES[f][r].relayable {
                n += 1;
            }
            r += 1;
        }
        f += 1;
    }
    n
}

/// The declared ids (the relayable ones only, if asked), sorted by token. Two
/// rows sharing a token fail the build.
const fn sorted<const N: usize>(relayable_only: bool) -> [RuleId; N] {
    let mut out = [RuleId(""); N];
    let (mut n, mut f) = (0, 0);
    while f < FAMILIES.len() {
        let mut r = 0;
        while r < FAMILIES[f].len() {
            let rule = &FAMILIES[f][r];
            if !relayable_only || rule.relayable {
                let mut i = n;
                while i > 0 && before(rule.id.0, out[i - 1].0) {
                    out[i] = out[i - 1];
                    i -= 1;
                }
                assert!(i == 0 || before(out[i - 1].0, rule.id.0), "two rules share a token");
                out[i] = rule.id;
                n += 1;
            }
            r += 1;
        }
        f += 1;
    }
    out
}

const fn tokens() -> [&'static str; COUNT] {
    let mut out = [""; COUNT];
    let mut i = 0;
    while i < COUNT {
        out[i] = ALL[i].0;
        i += 1;
    }
    out
}

/// `a < b`, bytewise.
const fn before(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut i = 0;
    while i < a.len() && i < b.len() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
        i += 1;
    }
    a.len() < b.len()
}

impl fmt::Debug for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl FromStr for RuleId {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        RuleId::ALL
            .iter()
            .copied()
            .find(|r| r.token() == s)
            .ok_or_else(|| format!("unknown RFC rule token: {s}"))
    }
}

impl Serialize for RuleId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0)
    }
}

impl<'de> Deserialize<'de> for RuleId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let token = String::deserialize(deserializer)?;
        token.parse().map_err(|_| serde::de::Error::unknown_variant(&token, &TOKENS))
    }
}

/// The `one_message` contract, checked where a family's tests judge their
/// fixtures: every finding of a `one_message` rule over the whole view is the
/// one it states judging the message alone. Findings compare with their
/// message index and their relay mark taken out, and a repeat is judged by no
/// rule of the flag.
#[cfg(test)]
pub(crate) fn judged_alone(
    body: &dyn Obligation,
    wire: &crate::WireView<'_>,
) -> Vec<crate::Finding> {
    let whole = body.eval(wire);
    let Some(first) = whole.first() else { return whole };
    if !first.rule.rule().one_message {
        return whole;
    }
    let keyed = |findings: &[crate::Finding], at: usize| -> Vec<String> {
        findings
            .iter()
            .map(|f| {
                format!("{:?}", crate::Finding { anchor: 0, relayed: false, ..f.clone() })
                    .replace(&format!("_msg: {at},"), "_msg: #,")
                    .replace(&format!("_msg: {at} "), "_msg: # ")
            })
            .collect()
    };
    let mut alone = Vec::new();
    for (at, msg) in wire.msgs.iter().enumerate().filter(|(_, m)| !m.repeat) {
        let view = crate::WireView { msgs: std::slice::from_ref(msg), obs: wire.obs };
        alone.extend(keyed(&body.eval(&view), 0).into_iter().map(|f| (at, f)));
    }
    let mut seen: Vec<(usize, String)> = whole
        .iter()
        .flat_map(|f| keyed(std::slice::from_ref(f), f.anchor).into_iter().map(|k| (f.anchor, k)))
        .collect();
    seen.sort();
    alone.sort();
    assert_eq!(seen, alone, "{} judges more than one message", first.rule);
    whole
}
