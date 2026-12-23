//! The To-tag of a request sent outside any dialog: absent.

use std::collections::{BTreeMap, BTreeSet};

use crate::rules::authorship::{authorship, Authorship};
use crate::rules::charge::charge;
use crate::rules::Obligation;
use crate::verdict::{Decision, Evidence, Finding, RuleId};
use crate::wire::{Kind, Msg, Observation, WireView};

use super::parties::Parties;
use super::to_tag::{tag_pair, TagPair};

/// Methods that can legitimately OPEN a transaction outside a dialog. Every
/// other verb (BYE, ACK, UPDATE, INFO, PRACK, CANCEL) is intrinsically
/// in-dialog, where a To-tag is what the request owes rather than what it may
/// not state.
const DIALOG_INITIATING_METHODS: &[&str] =
    &["INVITE", "REGISTER", "SUBSCRIBE", "OPTIONS", "REFER", "MESSAGE", "PUBLISH", "NOTIFY"];

/// The initiating methods that create no dialog, whatever answers them.
const DIALOGLESS_METHODS: &[&str] = &["REGISTER", "OPTIONS", "MESSAGE", "PUBLISH"];

/// **§8.1.1.2 — a request outside any dialog states no To-tag.** The To-tag is
/// the peer's half of the §12 dialog identifier, and a request outside any
/// dialog has no peer yet: a tag on one names a dialog that does not exist, and
/// a strict UAS answers 481 rather than creating it.
///
/// **The occasion is one fresh dialog-initiating request that carries no
/// To-tag, or one whose tag pair names no dialog its sender ever saw stated on
/// that Call-ID**, the first request there or a later one. A
/// request naming a dialog the sender saw, ended or not, is no occasion.
/// CANCEL and the other intrinsically in-dialog verbs are none at any point,
/// CANCEL's tag semantics belonging to the §9.1 rules that pair it with its
/// INVITE.
///
/// Undecidable, a To-tag no message named to the sender where:
/// - the sender forwarded the request, in a view not recorded at its taker's
///   own socket: the tag is its author's, who may hold a dialog the view lacks;
/// - another party stated that dialog in view, or the sender itself did in a
///   view not recorded at its own socket: what named it to the sender crossed
///   elsewhere;
/// - the view does not hold the Call-ID from its start: the dialog may predate
///   it. A closed observation holds every call from its start, an open one a
///   call whose first message is a dialog-initiating request with no To-tag.
///
/// Charges the endpoint that sent the request.
pub struct NoToTagOnInitialRequest;

impl Obligation for NoToTagOnInitialRequest {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let parties = Parties::of(wire.msgs);
        let mut calls: BTreeMap<&str, Call<'_>> = BTreeMap::new();
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            if msg.call_id.is_empty() {
                continue;
            }
            let (sender, taker) = (parties.sent_by(msg), parties.took(msg));
            let call = calls.entry(msg.call_id.as_str()).or_insert_with(|| Call {
                from_start: wire.obs.closed || initiates(msg) && tag_pair(msg).is_none(),
                ..Call::default()
            });
            if !msg.repeat && initiates(msg) {
                if let Some(d) = call.decision(wire.obs, sender, msg, mi) {
                    let charged = matches!(d, Decision::Violated(_));
                    out.push(charge(RuleId::NoToTagOnInitialRequest, msg, mi, d));
                    if charged {
                        call.heard.entry(taker).or_default().absorb(msg);
                        continue;
                    }
                }
            }
            call.said.entry(sender).or_default().absorb(msg);
            call.heard.entry(taker).or_default().absorb(msg);
            if matches!(msg.kind, Kind::Response { .. }) {
                call.heard.entry(sender).or_default().absorb(msg);
            }
        }
        out
    }
}

/// Whether `msg` is a request that may open a transaction outside a dialog.
fn initiates(msg: &Msg) -> bool {
    matches!(msg.kind, Kind::Request { .. }) && is_one_of(msg, DIALOG_INITIATING_METHODS)
}

/// Whether the method of `msg`, or of the request it answers, is in `methods`.
fn is_one_of(msg: &Msg, methods: &[&str]) -> bool {
    methods.iter().any(|m| method_of(msg).eq_ignore_ascii_case(m))
}

fn method_of(msg: &Msg) -> &str {
    match &msg.kind {
        Kind::Request { method } => method,
        Kind::Response { .. } => &msg.cseq_method,
    }
}

/// The dialogs some messages of one Call-ID stated (RFC 3261 §12.1): by the tag
/// pair of a To-tagged request, or of a 101-299 to a request that can create a
/// dialog; and by the From-tag of a dialog-creating request alone, whose UAS
/// may send on the dialog before it answers (RFC 6665 §4.4.1). A non-2xx final
/// creates none.
#[derive(Default)]
struct Stated {
    pairs: BTreeSet<TagPair>,
    callers: BTreeSet<String>,
}

impl Stated {
    fn absorb(&mut self, msg: &Msg) {
        let states_a_dialog = match &msg.kind {
            Kind::Request { .. } => true,
            Kind::Response { status } => {
                (101..300).contains(status) && !is_one_of(msg, DIALOGLESS_METHODS)
            }
        };
        if !states_a_dialog {
            return;
        }
        if let Some(pair) = tag_pair(msg) {
            self.pairs.insert(pair);
        } else if initiates(msg) && !is_one_of(msg, DIALOGLESS_METHODS) {
            self.callers.extend(msg.from_tag.clone());
        }
    }

    /// Whether the dialog `msg` names by `pair` is one of these.
    fn holds(&self, msg: &Msg, pair: &TagPair) -> bool {
        self.pairs.contains(pair)
            || msg.to_tag.as_ref().is_some_and(|remote| self.callers.contains(remote))
    }
}

/// One Call-ID of a view, each party named as [`Parties`] names it.
#[derive(Default)]
struct Call<'a> {
    /// Whether the view holds it from its first message.
    from_start: bool,
    /// What each party saw stated: in the messages it took, and in the
    /// responses it sent.
    heard: BTreeMap<&'a str, Stated>,
    /// What each party stated in the messages it sent, the requests charged
    /// here left out.
    said: BTreeMap<&'a str, Stated>,
}

impl Call<'_> {
    /// The verdict on the dialog-initiating request `msg`, at `mi`, as `sender`
    /// sent it: `None` where it names a dialog `sender` saw stated.
    fn decision(&self, obs: &Observation, sender: &str, msg: &Msg, mi: usize) -> Option<Decision> {
        let Some(pair) = tag_pair(msg) else { return Some(Decision::Compliant) };
        if self.heard.get(sender).is_some_and(|stated| stated.holds(msg, &pair)) {
            return None;
        }
        let at_the_sender = obs.recorded_at(&msg.src);
        let named_in_view = self.said.iter().any(|(party, stated)| {
            !(at_the_sender && *party == sender) && stated.holds(msg, &pair)
        });
        let forwarded = authorship(msg) == Authorship::Forwarded && !obs.recorded_at(&msg.dst);
        Some(if forwarded {
            Decision::Undecidable("the sender forwarded the request: its To-tag is another's")
        } else if named_in_view {
            Decision::Undecidable("the dialog is stated in view, on no message its sender took")
        } else if !self.from_start {
            Decision::Undecidable("the view may have joined the call after the dialog was stated")
        } else {
            Decision::Violated(Evidence::ForbiddenHeaderPresent {
                forbidden_msg: mi,
                forbidden_hop: msg.hop,
                forbidden_ts_us: msg.at_us,
                on: method_of(msg).to_string(),
                header: "To;tag".to_string(),
                value: msg.to_tag.clone().unwrap_or_default(),
            })
        })
    }
}
