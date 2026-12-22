//! What an endpoint says about what it accepts — the `Allow` / `Supported` /
//! `Require` / `Unsupported` / `Accept` family, and the rejections RFC 3261 §8.2
//! spells in terms of them. EIGHT obligations, each read at one endpoint:
//!
//!   - [`AllowSupportedOnInvite`] (§13.2.1 / §20.37): a re-INVITE and an INVITE
//!     2xx advertise what their sender accepts.
//!   - [`UnknownMethodRefused`] (§8.2.1 / §21.5.2): an unrecognised METHOD
//!     is answered 501, or 405 with an `Allow` that omits it.
//!   - [`UnsupportedExtension420`] (§8.2.2): an unsupported `Require` tag is
//!     answered 420 with `Unsupported`.
//!   - [`Unsupported415Accepts`] (§8.2.3): a 415 names the formats its sender
//!     does accept.
//!   - [`UnsupportedExtension421`] (§21.4.15): a 421 lists what it demands.
//!   - [`ChallengeCarriesAuthenticate`] (§21.4.2 / §21.4.8): an in-dialog 401
//!     or 407 carries the challenge its status names.
//!   - [`OptionsResponseEchoes`] (§11.2): a 2xx to OPTIONS describes the
//!     sender's capabilities.
//!   - [`NoRequireOnCancelOrAck`] (§8.2.2.3): a CANCEL, and the ACK of a
//!     non-2xx final, demand no extension at all.
//!
//! **A rejection is judged at its TAKER**, because that is the endpoint the
//! obligation runs against: the request arrived at it, and what it answered is
//! its own emission. The occasion is keyed by `(taker, Call-ID, top-Via
//! branch)` — RFC 3261 §17's transaction identity, the taker named by the
//! socket the request reached, whichever socket answers (`Sides`) — so a
//! §17.2.3 retransmission of the request neither opens a second occasion nor
//! replaces the answer already recorded, and a retransmitted final is the same
//! answer again.
//!
//! **Facts beyond the wire model come from `Msg::head` via `sip_message::sniff`
//! — never parsed here.** Where the unreadable header is what would make the
//! occasion EXIST (the `Require` tags on a request), there is no occasion at
//! all; where the occasion stands on wire-model facts and only its verdict
//! needs the bytes, the occasion is `Undecidable`.

use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};

use sip_message::sniff;

use crate::verdict::{Decision, Evidence, Finding, RuleId};
use crate::wire::{Kind, Msg, WireView};

use super::branch::{BranchKey, BranchReading};
use super::correlation::Parties;
use super::sides::Sides;
use super::Obligation;

crate::registry::rules! {
    /// RFC 3261 §13.2.1 / §20.37: a re-INVITE and a 2xx to an INVITE advertise Allow and Supported.
    /// Charges the endpoint that sent the message.
    AllowSupportedOnInvite = "allow-supported-on-invite";
    /// RFC 3261 §8.2.1 / §21.5.2: a UAS handed a method no modern UA recognises refuses it, 501,
    /// or 405 with an `Allow` that does not list it. Charges that UAS.
    UnknownMethodRefused = "unknown-method-refused";
    /// RFC 3261 §8.2.2: a UAS handed a `Require` option tag it does not support answers 420
    /// carrying `Unsupported`. Charges that UAS.
    UnsupportedExtension420 = "unsupported-extension-420";
    /// RFC 3261 §8.2.3: a 415 names the formats its sender does accept, via `Accept` /
    /// `Accept-Encoding` / `Accept-Language`. Charges the sender.
    Unsupported415Accepts = "unsupported-415-accepts";
    /// RFC 3261 §21.4.15: a 421 lists the extensions it demands of the UAC in a `Require` header.
    /// Charges the endpoint that sent it.
    UnsupportedExtension421 = "unsupported-extension-421";
    /// RFC 3261 §21.4.2 / §21.4.8 / §22.2 / §22.3: a 401 to an in-dialog request carries
    /// `WWW-Authenticate`, a 407 `Proxy-Authenticate`. Charges the endpoint that sent it.
    ChallengeCarriesAuthenticate = "challenge-carries-authenticate";
    /// RFC 3261 §11.2: a 2xx to OPTIONS describes the sender's capabilities (`Allow` / `Supported`
    /// / `Accept`). Charges the sender; its bare relay of a far UAS's bare 2xx is marked relayed.
    OptionsResponseEchoes = "options-response-echoes", relayable;
    /// RFC 3261 §8.2.2.3: a CANCEL, and the ACK of a non-2xx final, state no `Require` /
    /// `Proxy-Require` — a transaction-management request imposes no extension. Charges the sender.
    NoRequireOnCancelOrAck = "no-require-on-cancel-or-ack";
}

/// How long an OPEN observation must keep running past a request before "it was
/// never answered" reads as an absence rather than a truncation.
///
/// One second. RFC 3261 §17.2.2 has a non-INVITE UAS answer from the core, and
/// §17.2.1 starts the INVITE UAS's retransmission ladder at T1 (500 ms) — a
/// recording that ran a full second past the request and carries no answer
/// shows silence, not a cut. In a CLOSED observation it collapses.
pub const ANSWER_WINDOW_US: u64 = 1_000_000;

/// Methods a modern UA recognises — anything else is the §8.2.1 occasion.
const RECOGNISED_METHODS: &[&str] = &[
    "INVITE",
    "ACK",
    "BYE",
    "CANCEL",
    "OPTIONS",
    "REGISTER",
    "PRACK",
    "UPDATE",
    "INFO",
    "REFER",
    "SUBSCRIBE",
    "NOTIFY",
    "MESSAGE",
    "PUBLISH",
];

/// Option tags a modern UA recognises — a `Require` naming anything else is the
/// §8.2.2 occasion.
const RECOGNISED_OPTION_TAGS: &[&str] = &[
    "100rel",
    "timer",
    "replaces",
    "gruu",
    "path",
    "outbound",
    "eventlist",
    "sec-agree",
    "resource-priority",
];

/// The transaction one rejection obligation rides, as its TAKER names it:
/// RFC 3261 §17's `(Call-ID, top-Via branch)` at one endpoint.
type TxnKey<'a> = (&'a str, &'a str, &'a str);

/// The key of the transaction `msg` rides, at the socket its request reached
/// (a request's destination, a response's request's), or `None` where the
/// vantage carried no branch to name the transaction by.
fn uas_key<'a>(sides: &Sides<'a>, msg: &'a Msg) -> Option<TxnKey<'a>> {
    let branch = msg.via_branch.as_deref().filter(|b| !b.is_empty())?;
    Some((sides.uas(msg), msg.call_id.as_str(), branch))
}

/// What one endpoint answered on one transaction: the FIRST final it sent, and
/// how many rows of the header the correct rejection owes it carried.
#[derive(Clone, Copy)]
struct Answer {
    /// Index into the view's `msgs`.
    msg: usize,
    status: u16,
    /// `None` where the vantage carried no header block for the answer.
    listed_rows: Option<u32>,
}

/// **RFC 3261 §13.2.1 / §20.37 — a re-INVITE and an INVITE 2xx advertise Allow
/// and Supported.** The peer negotiates `Require` against what the sender says
/// it accepts, so a re-offer or an answer that carries neither header hides the
/// sender's capability set. A B2BUA that strips them on re-offers is the case
/// this catches; the test UA never inspects them.
///
/// The occasion is ONE such message the endpoint took. Charges the endpoint
/// that sent it.
///
/// **Three exemptions, each because the message is not a re-offer.** The FIRST
/// INVITE this vantage saw the user agent take on a call opens the negotiation,
/// at whichever of its sockets ([`Parties`]) it took it. A
/// later INVITE repeating that branch is a §17.2.3 retransmission of it. And a
/// dialog-ESTABLISHING INVITE — one carrying no To tag — is a fresh attempt on
/// the call (the §22.2 retry after a 401), never an in-dialog re-offer.
pub struct AllowSupportedOnInvite;

impl Obligation for AllowSupportedOnInvite {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        // The first INVITE branch each endpoint took per call — the one that
        // opened the negotiation, and the branch its retransmissions repeat.
        let parties = Parties::of(wire.msgs);
        let mut opened: BTreeMap<(&str, &str), &str> = BTreeMap::new();
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            let status = match &msg.kind {
                Kind::Request { method } => {
                    if !method.eq_ignore_ascii_case("INVITE") {
                        continue;
                    }
                    let branch = msg.via_branch.as_deref().unwrap_or_default();
                    match opened.entry((parties.took(msg), msg.call_id.as_str())) {
                        Entry::Vacant(e) => {
                            e.insert(branch);
                            continue; // the INVITE that opened the negotiation
                        }
                        // A same-branch repeat is a §17.2.3 retransmission of
                        // that INVITE, exempt exactly as the original is.
                        Entry::Occupied(e) if *e.get() == branch => continue,
                        Entry::Occupied(_) => {}
                    }
                    // A second To-tag-less INVITE is another attempt at
                    // establishing the dialog (§22.2 auth retry), not a re-offer.
                    if msg.to_tag.as_deref().is_none_or(str::is_empty) {
                        continue;
                    }
                    0
                }
                Kind::Response { status } => {
                    if !(200..300).contains(status)
                        || !msg.cseq_method.eq_ignore_ascii_case("INVITE")
                    {
                        continue;
                    }
                    *status
                }
            };
            let finding = |decision| Finding {
                rule: RuleId::AllowSupportedOnInvite,
                emitter: msg.src.to_string(),
                taker: msg.dst.to_string(),
                cseq: msg.cseq,
                relayed: false,
                anchor: mi,
                decision,
            };
            let Some(head) = msg.head.as_deref() else {
                out.push(finding(Decision::Undecidable("no header block at this vantage")));
                continue;
            };
            let missing: Vec<String> = ["Allow", "Supported"]
                .into_iter()
                .filter(|name| !sniff::has_header(head, name))
                .map(str::to_string)
                .collect();
            if missing.is_empty() {
                out.push(finding(Decision::Compliant));
                continue;
            }
            out.push(finding(Decision::Violated(Evidence::CapabilitiesNotAdvertised {
                capability_msg: mi,
                capability_hop: msg.hop,
                capability_ts_us: msg.at_us,
                missing,
                status,
            })));
        }
        out
    }
}

/// **§8.2.1 / §21.5.2 — an unrecognised request method is refused.** A UAS
/// handed a verb it does not implement tells the sender so, rather than leave
/// it to retry into silence. A real UAS rejects the unknown method; the test UA
/// answers whatever it is handed, which is what makes this worth checking on
/// the recording.
///
/// Which methods a UAS recognises is its own state, so no wire fact tells a
/// method it does not recognise (501, §21.5.2) from one it recognises and does
/// not serve (405 with `Allow`, §8.2.1). Either discharges the occasion, the
/// 405 only when its `Allow` does not list the method. The cost: a 405 to a
/// method nobody recognises passes, so a UAS that owes 501 is held to it by
/// its own tests alone.
///
/// The occasion is ONE request the endpoint TOOK whose method is none of the
/// recognised ones, compared case-sensitively (§7.1), keyed by its
/// transaction. Charges that endpoint. A 481 to a request that reached its
/// taker after a BYE on its dialog (§12.2.2: the dialog is matched first) also
/// discharges it — any other final, or none at all, is the miss. A 481 to a
/// request that may have crossed its taker's own BYE is `Undecidable`. A
/// request the vantage carried no branch for names no transaction and is no
/// occasion; an answer whose header block the vantage lost is `Undecidable`.
pub struct UnknownMethodRefused;

impl Obligation for UnknownMethodRefused {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let taken = |msg: &Msg| match &msg.kind {
            Kind::Request { method } => !RECOGNISED_METHODS.contains(&method.as_str()),
            Kind::Response { .. } => false,
        };
        let allows = |answer: &Answer, method: &str| {
            wire.msgs
                .get(answer.msg)
                .and_then(|m| m.head.as_deref())
                .is_some_and(|head| sniff::option_tags(head, "Allow").iter().any(|m| m == method))
        };
        rejections(wire, RuleId::UnknownMethodRefused, taken, "Allow", |occasion, answer| {
            let discharged = answer.is_some_and(|a| match a.status {
                501 => true,
                405 => a.listed_rows.unwrap_or(0) > 0 && !allows(&a, occasion.method),
                _ => false,
            });
            (
                discharged,
                Evidence::RejectionNotIssued {
                    rejection_msg: occasion.msg,
                    rejection_hop: occasion.hop,
                    rejection_ts_us: occasion.ts_us,
                    method: occasion.method.to_string(),
                    branch: occasion.branch.to_string(),
                    unsupported_tags: Vec::new(),
                    answered_status: answer.map_or(0, |a| a.status),
                    listed_rows: answer.and_then(|a| a.listed_rows).unwrap_or(0),
                },
            )
        })
    }
}

/// **§8.2.2 — an unsupported `Require` tag is answered 420 with
/// `Unsupported`.** A UAS that cannot honour a mandatory extension refuses the
/// request and names the tags it refused, so the UAC can retry without them.
/// A real UAS refuses; the test UA ignores `Require` entirely.
///
/// The occasion is ONE request the endpoint TOOK whose `Require` names a tag
/// outside the recognised set, keyed by its transaction. Charges that endpoint.
/// A 420 carrying at least one `Unsupported` row discharges it, and so does a
/// 481 to a request that reached its taker after a BYE on its dialog: the
/// taker matches the dialog before it reads `Require` (§12.2.2). A 481 to a
/// request that may have crossed its taker's own BYE is `Undecidable`. A
/// request whose header block the vantage lost is NOT an occasion — the
/// `Require` tags are what would make it one. Nor is a CANCEL or an ACK: the
/// UAS ignores their `Require` (§8.2.2.3), and no ACK draws a response.
pub struct UnsupportedExtension420;

impl Obligation for UnsupportedExtension420 {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let taken = |msg: &Msg| match &msg.kind {
            Kind::Request { method } => {
                !method.eq_ignore_ascii_case("CANCEL")
                    && !method.eq_ignore_ascii_case("ACK")
                    && !unsupported_require(msg).is_empty()
            }
            Kind::Response { .. } => false,
        };
        rejections(
            wire,
            RuleId::UnsupportedExtension420,
            taken,
            "Unsupported",
            |occasion, answer| {
                let discharged =
                    answer.is_some_and(|a| a.status == 420 && a.listed_rows.unwrap_or(0) > 0);
                (
                    discharged,
                    Evidence::RejectionNotIssued {
                        rejection_msg: occasion.msg,
                        rejection_hop: occasion.hop,
                        rejection_ts_us: occasion.ts_us,
                        method: occasion.method.to_string(),
                        branch: occasion.branch.to_string(),
                        unsupported_tags: unsupported_require(occasion.request),
                        answered_status: answer.map_or(0, |a| a.status),
                        listed_rows: answer.and_then(|a| a.listed_rows).unwrap_or(0),
                    },
                )
            },
        )
    }
}

/// The `Require` option tags `msg` states that no modern UA recognises,
/// lower-cased for comparison — the §8.2.2 occasion, and the list a 420 owes in
/// `Unsupported`. Empty where the header is absent, names nothing unrecognised,
/// or the vantage carried no header block.
fn unsupported_require(msg: &Msg) -> Vec<String> {
    msg.head
        .as_deref()
        .map(|head| {
            sniff::option_tags(head, "Require")
                .into_iter()
                .map(|t| t.to_ascii_lowercase())
                .filter(|t| !RECOGNISED_OPTION_TAGS.contains(&t.as_str()))
                .collect()
        })
        .unwrap_or_default()
}

/// **§8.2.3 — a 415 names the formats its sender does accept.** Rejecting a
/// body without saying what would have been acceptable leaves the UAC nothing
/// to retry with, so §8.2.3 has the 415 carry `Accept`, `Accept-Encoding` or
/// `Accept-Language`. A real UAS guides the retry; the test UA does not.
///
/// The occasion is ONE 415 the endpoint SENT. Charges it. Any ONE of the three
/// headers meets the obligation. A §17.2.1 retransmission of that 415 is the
/// same answer again, not a second occasion.
pub struct Unsupported415Accepts;

impl Obligation for Unsupported415Accepts {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        sent_response_owes(
            wire,
            RuleId::Unsupported415Accepts,
            |status| status == 415,
            &["Accept", "Accept-Encoding", "Accept-Language"],
        )
    }
}

/// **§21.4.15 — a 421 lists the extensions it demands.** A 421 without
/// `Require` tells the UAC an extension is needed but not which, so there is
/// nothing to retry with. A real UAC reads the list and retries; the test UA
/// does not.
///
/// The occasion is ONE 421 the endpoint SENT. Charges it. A `Require` naming at
/// least one option tag meets it — an empty header states no demand.
pub struct UnsupportedExtension421;

impl Obligation for UnsupportedExtension421 {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        sent_response_owes(
            wire,
            RuleId::UnsupportedExtension421,
            |status| status == 421,
            &["Require"],
        )
    }
}

/// The challenge each challenging status carries (RFC 3261 §21.4.2, §21.4.8).
const CHALLENGES: &[(u16, &str)] = &[(401, "WWW-Authenticate"), (407, "Proxy-Authenticate")];

/// **§21.4.2 / §21.4.8 — a 401 carries `WWW-Authenticate`, a 407
/// `Proxy-Authenticate`.** A challenge without the header names no realm and
/// no nonce, so the UAC has nothing to retry with (§22.2, §22.3). A real UAS
/// states it; the test UA answers whatever status it is told.
///
/// The occasion is ONE 401 or 407 the endpoint SENT to a request this vantage
/// saw carry a To tag: an in-dialog request. Charges the sender. A final to a
/// request the vantage never saw, or to one without a To tag, is no occasion.
/// Only the header its own status names meets it. A §17.2.1 retransmission of
/// that final is the same answer again, not a second occasion.
pub struct ChallengeCarriesAuthenticate;

impl Obligation for ChallengeCarriesAuthenticate {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let sides = Sides::of(wire.msgs);
        let mut in_dialog: BTreeSet<(TxnKey<'_>, &str)> = BTreeSet::new();
        let mut judged: BTreeSet<(TxnKey<'_>, u16)> = BTreeSet::new();
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            let Some(key) = uas_key(&sides, msg) else { continue };
            let method = msg.cseq_method.as_str();
            let status = match &msg.kind {
                Kind::Request { .. } => {
                    if msg.to_tag.as_deref().is_some_and(|t| !t.is_empty()) {
                        in_dialog.insert((key, method));
                    }
                    continue;
                }
                Kind::Response { status } => *status,
            };
            let Some((_, owed)) = CHALLENGES.iter().find(|(s, _)| *s == status) else { continue };
            if !in_dialog.contains(&(key, method)) || !judged.insert((key, status)) {
                continue;
            }
            out.push(response_finding(RuleId::ChallengeCarriesAuthenticate, mi, msg, &[*owed]));
        }
        out
    }
}

/// **§11.2 — a 2xx to OPTIONS describes the sender's capabilities.** OPTIONS
/// asks what the peer supports, so its 2xx answers with the same `Allow` /
/// `Supported` / `Accept` an INVITE response would carry; a bare 200 answers
/// the query with nothing.
///
/// The occasion is ONE 2xx the endpoint SENT to an OPTIONS its transaction
/// carried — the request is required, so a 2xx whose OPTIONS this vantage never
/// saw settles nothing and is not an occasion. Charges the sender. Any ONE of
/// the three headers meets it.
///
/// **A bare 2xx the endpoint relays from a bare far 2xx is marked `relayed`**:
/// it asked onward and carries back the far UAS's answer, whose miss the far
/// UAS is charged with on its own occasion (`onward`). A relay that took a far
/// 2xx carrying any of the three and answers bare dropped them, and is charged.
pub struct OptionsResponseEchoes;

/// The headers §11.2 asks of a 2xx to OPTIONS, any one of which meets it.
const OPTIONS_OWED: &[&str] = &["Allow", "Supported", "Accept"];

/// Whether the header block `head` carries any of [`OPTIONS_OWED`].
fn carries_any(head: &[u8]) -> bool {
    OPTIONS_OWED.iter().any(|name| sniff::has_header(head, name))
}

impl Obligation for OptionsResponseEchoes {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        // The OPTIONS transactions each endpoint took — a 2xx is judged only on
        // one of them.
        let sides = Sides::of(wire.msgs);
        let mut onward = OnwardAnswers::of(wire.msgs, &sides);
        let mut asked: BTreeMap<TxnKey<'_>, u64> = BTreeMap::new();
        let mut answered: BTreeMap<TxnKey<'_>, ()> = BTreeMap::new();
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            match &msg.kind {
                Kind::Request { method } if method.eq_ignore_ascii_case("OPTIONS") => {
                    if let Some(key) = uas_key(&sides, msg) {
                        asked.entry(key).or_insert(msg.at_us);
                    }
                }
                Kind::Response { status } if (200..300).contains(status) => {
                    if !msg.cseq_method.eq_ignore_ascii_case("OPTIONS") {
                        continue;
                    }
                    let Some(key) = uas_key(&sides, msg) else { continue };
                    let Some(&took_us) = asked.get(&key) else { continue };
                    if answered.insert(key, ()).is_some() {
                        continue;
                    }
                    let relays_bare = onward.relays_bare(mi, [msg.src.as_str(), key.0], took_us);
                    let mut finding =
                        response_finding(RuleId::OptionsResponseEchoes, mi, msg, OPTIONS_OWED);
                    finding.relayed = relays_bare && finding.violated();
                    out.push(finding);
                }
                _ => {}
            }
        }
        out
    }
}

/// **RFC 3261 §8.2.2.3 — a transaction-management request imposes no extension
/// requirement.** `Require` / `Proxy-Require` MUST NOT ride a CANCEL, nor the
/// ACK of a non-2xx final: both are hop-by-hop, both are answered by the
/// transaction layer rather than the core, and a peer that honours the demand
/// would have to 420 a message no 420 can be sent for.
///
/// **A CANCEL is an occasion on its own bytes.** An ACK is one only where this
/// vantage can SHOW it acknowledges a non-2xx: §17.1.1.3 has that ACK generated
/// by the client transaction on the INVITE's own branch, so the branch walk
/// (`super::branch`) pairs it with the final its sender took there. An ACK on
/// a branch carrying no such final is the §13.2.2.4 2xx ACK — a fresh
/// transaction, out of §8.2.2.3's scope — and opens nothing.
///
/// Charges the endpoint that sent the request, which wrote the header.
pub struct NoRequireOnCancelOrAck;

impl Obligation for NoRequireOnCancelOrAck {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let branches = BranchReading::of(wire.msgs);
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            if msg.repeat {
                continue;
            }
            let Kind::Request { method } = &msg.kind else { continue };
            let acks_non_2xx = || {
                let Some(branch) = msg.via_branch.as_deref().filter(|b| !b.is_empty()) else {
                    return false;
                };
                branches
                    .at(&BranchKey::sent_by(msg, branch))
                    .and_then(|b| b.first_final)
                    .and_then(|i| wire.msgs[i].status())
                    .is_some_and(|s| (300..=699).contains(&s))
            };
            if !(method.eq_ignore_ascii_case("CANCEL")
                || (method.eq_ignore_ascii_case("ACK") && acks_non_2xx()))
            {
                continue;
            }
            let finding = |decision| Finding {
                rule: RuleId::NoRequireOnCancelOrAck,
                emitter: msg.src.clone(),
                taker: msg.dst.clone(),
                cseq: msg.cseq,
                relayed: false,
                anchor: mi,
                decision,
            };
            let Some(head) = msg.head.as_deref() else {
                out.push(finding(Decision::Undecidable("no header block at this vantage")));
                continue;
            };
            // Named in §8.2.2.3's own order; a message stating both is ONE
            // offence, reported on the first row it wrote.
            let demanded = ["Require", "Proxy-Require"]
                .into_iter()
                .map(|name| (name, sniff::option_tags(head, name)))
                .find(|(_, tags)| !tags.is_empty());
            let Some((header, tags)) = demanded else {
                out.push(finding(Decision::Compliant));
                continue;
            };
            out.push(finding(Decision::Violated(Evidence::ForbiddenHeaderPresent {
                forbidden_msg: mi,
                forbidden_hop: msg.hop,
                forbidden_ts_us: msg.at_us,
                on: method.clone(),
                header: header.to_string(),
                value: tags.join(", "),
            })));
        }
        out
    }
}

mod onward;
mod walks;

use onward::OnwardAnswers;
use walks::{rejections, response_finding, sent_response_owes};

#[cfg(test)]
mod tests;
