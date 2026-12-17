//! The To-tag of a request an endpoint sends: absent outside a dialog, present
//! inside one.

use std::collections::{BTreeSet, HashMap};

use crate::verdict::{Decision, Evidence, Finding, RuleId};
use crate::wire::{Kind, Msg, WireView};

use crate::rules::charge::charge;
use crate::rules::Obligation;

use super::parties::Parties;

/// Methods that can legitimately OPEN a transaction outside a dialog. Every
/// other verb (BYE, ACK, UPDATE, INFO, PRACK, CANCEL) is intrinsically
/// in-dialog, where a To-tag is what the request owes rather than what it may
/// not state.
const DIALOG_INITIATING_METHODS: &[&str] =
    &["INVITE", "REGISTER", "SUBSCRIBE", "OPTIONS", "REFER", "MESSAGE", "PUBLISH", "NOTIFY"];

/// **§8.1.1.2 — a request outside any dialog states no To-tag.** The To-tag is
/// the peer's half of the §12 dialog identifier, and a dialog-initiating request
/// has no peer yet: a tag on one names a dialog that does not exist, and a
/// strict UAS answers 481 rather than creating it.
///
/// **The occasion is the FIRST message an endpoint puts on a Call-ID, in either
/// direction** — that is the point at which nothing yet names a dialog from
/// that endpoint's seat. Once ANY traffic for the Call-ID has crossed, later
/// same-Call-ID requests are no occasion; CANCEL and the other intrinsically
/// in-dialog verbs are no occasion at any point, CANCEL's tag semantics
/// belonging to the §9.1 rules that pair it with its INVITE.
///
/// Every fact is a wire-model one, so the occasion is always DECIDED. Charges
/// the endpoint that sent the request.
pub struct NoToTagOnInitialRequest;

impl Obligation for NoToTagOnInitialRequest {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let parties = Parties::of(wire.msgs);
        let mut carried: HashMap<(String, String), ()> = HashMap::new();
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            if msg.call_id.is_empty() {
                continue;
            }
            let first_for_sender = carried.insert(parties.sender(msg), ()).is_none();
            carried.insert(parties.taker(msg), ());
            if msg.repeat || !first_for_sender {
                continue;
            }
            let Kind::Request { method } = &msg.kind else { continue };
            if !DIALOG_INITIATING_METHODS.iter().any(|m| method.eq_ignore_ascii_case(m)) {
                continue;
            }
            let decision = match msg.to_tag.as_deref().filter(|t| !t.is_empty()) {
                None => Decision::Compliant,
                Some(tag) => Decision::Violated(Evidence::ForbiddenHeaderPresent {
                    forbidden_msg: mi,
                    forbidden_hop: msg.hop,
                    forbidden_ts_us: msg.at_us,
                    on: method.clone(),
                    header: "To;tag".to_string(),
                    value: tag.to_string(),
                }),
            };
            out.push(charge(RuleId::NoToTagOnInitialRequest, msg, mi, decision));
        }
        out
    }
}

/// A dialog's two tags, unordered: the caller's and the callee's request name
/// the same dialog with From and To swapped.
type TagPair = (String, String);

/// The tag pair `msg` names, or `None` where it carries no To-tag.
fn tag_pair(msg: &Msg) -> Option<TagPair> {
    let to = msg.to_tag.as_deref().filter(|t| !t.is_empty())?;
    let from = msg.from_tag.as_deref().unwrap_or_default();
    Some(if from <= to {
        (from.to_string(), to.to_string())
    } else {
        (to.to_string(), from.to_string())
    })
}

/// What ONE endpoint watched happen to ONE Call-ID, as [`InDialogToTag`] needs
/// it: which dialogs are live, and which branches are exempt.
#[derive(Default)]
struct DialogWitness {
    /// Dialogs a To-tagged 2xx to INVITE confirmed, crossing in either
    /// direction, and no 2xx to BYE has ended since (§12.1, §15).
    confirmed: BTreeSet<TagPair>,
    /// Dialogs a To-tagged provisional to INVITE opened early, which neither a
    /// 2xx confirmed nor a non-2xx final to INVITE ended since (§12.1).
    early: BTreeSet<TagPair>,
    /// Dialogs a 2xx to BYE ended (§15.1). An ended dialog stays ended: a late
    /// copy of its INVITE's response re-opens nothing, and a fresh tag-less
    /// INVITE on the Call-ID is a new dialog-creating request.
    ended: BTreeSet<TagPair>,
    /// The peer's dialog tag as this endpoint RECEIVED it: the From-tag of a
    /// request sent to it, the To-tag of a response to a request it sent. Empty
    /// until the peer names itself — a 2xx this endpoint sends carries its own
    /// local tag and says nothing about the remote one.
    remote_tag: String,
    /// Top-Via branches of To-tag-less INVITEs: the dialog-ESTABLISHING
    /// transaction, whose retransmissions stay legitimately tag-less even after
    /// the 2xx lands.
    establishing_branches: BTreeSet<String>,
    /// Top-Via branches on which a non-2xx final crossed. The ACK for such a
    /// final is generated by the client transaction on the INVITE's own branch
    /// and copies that response's To verbatim (§17.1.1.3).
    non_2xx_branches: BTreeSet<String>,
    /// The establishing INVITE crossed in this direction.
    sent_establishing: bool,
    took_establishing: bool,
}

impl DialogWitness {
    /// This endpoint carried the establishing INVITE BOTH ways — a transparent
    /// relay for this Call-ID, forwarding a peer's headers unchanged. A missing
    /// tag is then the originating UA's finding, not the relay's.
    fn relays(&self) -> bool {
        self.sent_establishing && self.took_establishing
    }

    /// A confirmed dialog is live AND its remote tag exists: the answered
    /// INVITE gives the dialog, the tag the peer named gives the value every
    /// later request must reproduce. A peer that minted no tag leaves the
    /// remote tag null, and §12.2.1.1 then requires the To tag parameter to be
    /// OMITTED — nothing to demand.
    fn confirmed(&self) -> bool {
        !self.confirmed.is_empty() && !self.remote_tag.is_empty()
    }

    /// An early dialog is live and its remote tag is known.
    fn early_named(&self) -> bool {
        !self.early.is_empty() && !self.remote_tag.is_empty()
    }

    /// The verdict on a request this endpoint sends, or `None` where no
    /// obligation arises at all.
    fn decision(&self, msg: &Msg, mi: usize) -> Option<Decision> {
        let Kind::Request { method } = &msg.kind else { return None };
        // Beside an early dialog only, a tag-less INVITE is a new dialog-creating
        // request (a credentials retry §22.2, a redirect's recursion §8.1.3.4).
        let in_dialog =
            self.confirmed() || (self.early_named() && !method.eq_ignore_ascii_case("INVITE"));
        if !in_dialog || self.relays() || method.eq_ignore_ascii_case("CANCEL") {
            return None;
        }
        let branch = msg.via_branch.as_deref();
        if branch.is_some_and(|b| self.establishing_branches.contains(b)) {
            return None;
        }
        if method.eq_ignore_ascii_case("ACK")
            && branch.is_some_and(|b| self.non_2xx_branches.contains(b))
        {
            return None;
        }
        Some(match msg.to_tag.as_deref().filter(|t| !t.is_empty()) {
            Some(_) => Decision::Compliant,
            None => Decision::Violated(Evidence::RequiredHeaderAbsent {
                absent_msg: mi,
                absent_hop: msg.hop,
                absent_ts_us: msg.at_us,
                on: method.clone(),
                header: "To;tag".to_string(),
            }),
        })
    }

    /// Fold one carried message in, from this endpoint's side of it.
    fn observe(&mut self, msg: &Msg, sent: bool) {
        if !sent {
            let peer_tag = match &msg.kind {
                Kind::Request { .. } => &msg.from_tag,
                Kind::Response { .. } => &msg.to_tag,
            };
            if let Some(tag) = peer_tag.as_deref().filter(|t| !t.is_empty()) {
                self.remote_tag = tag.to_string();
            }
        }
        match &msg.kind {
            Kind::Request { method } => {
                if !method.eq_ignore_ascii_case("INVITE")
                    || msg.to_tag.as_deref().is_some_and(|t| !t.is_empty())
                {
                    return;
                }
                if let Some(b) = &msg.via_branch {
                    self.establishing_branches.insert(b.clone());
                }
                if sent {
                    self.sent_establishing = true;
                } else {
                    self.took_establishing = true;
                }
            }
            Kind::Response { status } => {
                let invite = msg.cseq_method.eq_ignore_ascii_case("INVITE");
                let pair = tag_pair(msg).filter(|p| !self.ended.contains(p));
                if let Some(pair) = pair {
                    if invite && (200..300).contains(status) {
                        self.early.remove(&pair);
                        self.confirmed.insert(pair);
                    } else if invite && (101..200).contains(status) {
                        if !self.confirmed.contains(&pair) {
                            self.early.insert(pair);
                        }
                    } else if msg.cseq_method.eq_ignore_ascii_case("BYE")
                        && (200..300).contains(status)
                    {
                        self.early.remove(&pair);
                        self.confirmed.remove(&pair);
                        self.ended.insert(pair);
                    }
                }
                if invite && (300..700).contains(status) {
                    self.early.clear();
                }
                if (300..700).contains(status) {
                    if let Some(b) = &msg.via_branch {
                        self.non_2xx_branches.insert(b.clone());
                    }
                }
            }
        }
    }
}

/// **§12.2.1.1 — a request sent within a dialog carries the dialog's remote
/// tag.** The To-tag is half the dialog identifier: a UAS handed a tag-less
/// in-dialog request cannot match it to the dialog and answers 481. The sender
/// mints the header out of its own dialog state, so its SENT requests are what
/// this judges.
///
/// **The occasion needs a live dialog from the sender's own seat**: a
/// To-tagged 2xx to INVITE answered it, or a To-tagged provisional opened it
/// early and no non-2xx final has ended it (§12.1), no 2xx to BYE has ended it
/// since (§15.1), and the peer named the remote tag on a message the sender
/// received. Beside an early dialog alone, or once every dialog on the Call-ID
/// has ended, a tag-less INVITE is a new dialog-creating request, not an
/// occasion. The received tag
/// is what makes the demand well-founded on either side — a UAS reads its own
/// local tag off the 2xx it sends, and a caller that minted no tag leaves the
/// remote tag null, which §12.2.1.1 has the sender express by OMITTING the To
/// tag parameter.
///
/// The exemptions keep it to genuine sender defects, and each is no occasion
/// rather than a pass: a request whose To is a verbatim echo of another message
/// is not the sender's to fill — CANCEL copies the INVITE it cancels (§9.1) and
/// the ACK of a non-2xx final copies that response (§17.1.1.3, correlated by
/// the INVITE branch they share); a retransmission of the dialog-establishing
/// INVITE (same branch) is still the tag-less initial request
/// [`NoToTagOnInitialRequest`] governs; and a relay forwarding a peer's headers
/// unchanged states nothing, so the finding lands on the UA that wrote the
/// header.
///
/// Every fact is a wire-model one, so the occasion is always DECIDED. Charges
/// the endpoint that sent the request.
pub struct InDialogToTag;

impl Obligation for InDialogToTag {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let parties = Parties::of(wire.msgs);
        let mut by: HashMap<(String, String), DialogWitness> = HashMap::new();
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            if msg.call_id.is_empty() {
                continue;
            }
            let sender = parties.sender(msg);
            if !msg.repeat {
                if let Some(d) = by.get(&sender).and_then(|w| w.decision(msg, mi)) {
                    out.push(charge(RuleId::InDialogToTag, msg, mi, d));
                }
            }
            by.entry(sender).or_default().observe(msg, true);
            by.entry(parties.taker(msg)).or_default().observe(msg, false);
        }
        out
    }
}
