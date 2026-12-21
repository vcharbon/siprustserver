//! The census: one sweep's worth of detector output, aggregated across a
//! corpus and printed as a report.
//!
//! Denominators travel with the hits. A rule's violation count means one thing
//! against ten occasions and another against ten thousand, and the share of
//! occasions the capture could not DECIDE is the price of each detector's
//! conservatism — stated, so a reader never mistakes an undecidable occasion
//! for a clean one.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::doc::FlowsDoc;

use rfc_rules::rules::retransmit::Class as RungClass;

use super::{scan_sut, Evidence, Hit, RfcRule, SutSet};
use rfc_rules::verdict::{
    AckBodyOnClosedRound, AckCseqUnmatched, AckRequireNotSubset, AckRouteDiverged,
    AnswerMLineCountDiffers, AnswerMediaTypeMismatched, AnswerStreamRetyped, AnswerTLineDiffers,
    CancelBranchUnmatched, CancelUriDiverged, DelayedOfferUnanswered, DirectionPairInvalid,
    HeldAndRejectedStreams, InfoPackageUnlisted, NoAck, NotifyAfterEnd, NotifyUnsubscribed,
    OfferLeftUnanswered, OfferWhilePending, PayloadTypeRemapped, ReOfferStreamsDropped,
    RejectedStreamWithoutFormat, SdpOriginDiverged, SecondAnswerDiverged, UnackedReject,
    UnknownDialogRequest, UnnotifiedSubscription,
};

/// What one rule found across the whole sweep.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleTally {
    pub hits: u64,
    /// Documents carrying at least one hit of this rule.
    pub documents: u64,
    /// Occasions the rule could have been broken — the rule's own population.
    pub occasions: u64,
    /// Of those, the ones the capture could DECIDE. `hits ⊆ decided ⊆
    /// occasions`.
    pub decided: u64,
    /// Hits by emitter role token.
    pub by_role: BTreeMap<String, u64>,
    /// Hits by the side a stated SUT set placed the emitter on
    /// ([`super::Side`]); empty — and absent — when no set was stated.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_side: BTreeMap<String, u64>,
    /// Hits whose emitter forwarded the message on rather than originating the
    /// behaviour (see [`Hit::relayed`]).
    pub relayed: u64,
    /// The rule's own distribution over its hits: the cancel rule's
    /// capture-time gap between the CANCEL and the 2xx, the PRACK rule's
    /// observed window the UAC had, the ACK rule's corroboration shape. Short
    /// gaps are the ones a distant capture point could have ordered wrongly.
    pub buckets: BTreeMap<String, u64>,
}

/// The messages the extraction set aside for one refusal reason key, summed
/// over the documents.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SetAsideTally {
    pub messages: u64,
    /// The captures carrying at least one of those messages, each once.
    pub captures: BTreeSet<String>,
}

/// One hit, located in the corpus.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocatedHit {
    /// Path of the flows document, as given to the sweep.
    pub document: String,
    /// The capture the document came from — the document's own directory name
    /// in the corpus layout.
    pub capture: String,
    #[serde(flatten)]
    pub hit: Hit,
}

/// A document the sweep could not read. Recorded rather than dropped: a census
/// that silently skipped a document would understate every count.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadFailure {
    pub document: String,
    pub reason: String,
}

/// The whole sweep: what was scanned, what each rule found, and every hit.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Census {
    /// Documents read and scanned.
    pub documents: u64,
    /// The captures those documents came from, each once: what this census
    /// covers, so a reader tells a capture with no hit from one never scanned.
    pub captures: BTreeSet<String>,
    pub groups: u64,
    pub legs: u64,
    pub messages: u64,
    /// The legs judged on one message only: their opening request was set
    /// aside (`opening_request_set_aside`), so only the rules reading one
    /// message alone ran there. Absent when none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub one_message_legs: u64,
    pub rules: BTreeMap<String, RuleTally>,
    /// The declared rules the census does not run, by token, each with why
    /// (`rfc_rules::registry::DEACTIVATED`): none has a tally in `rules`.
    /// Absent when none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deactivated: BTreeMap<String, String>,
    /// The messages the documents' extraction refused, which no rule read, by
    /// refusal reason key (the documents' `parse_failed_by_reason`). Absent
    /// when none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub parse_failed_by_reason: BTreeMap<String, SetAsideTally>,
    /// The messages the documents' extraction read with a failed header
    /// reading, by its reason key (the documents' `header_failed_by_reason`).
    /// Absent when none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub header_failed_by_reason: BTreeMap<String, SetAsideTally>,
    pub hits: Vec<LocatedHit>,
    pub failures: Vec<ReadFailure>,
    /// The SUT set every hit's `side` was placed by; absent when none was
    /// stated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sut: Option<SutSet>,
}

impl Census {
    /// A census with every active rule present at zero — a rule with no hits
    /// is a reported result, not a missing key — and every deactivated one
    /// named with why.
    pub fn new() -> Self {
        let mut census = Census::default();
        for rule in RfcRule::active() {
            census.rules.insert(rule.token().to_string(), RuleTally::default());
        }
        for off in rfc_rules::registry::DEACTIVATED {
            census.deactivated.insert(off.id.token().to_string(), off.why.to_string());
        }
        census
    }

    /// Scan one document into the census.
    pub fn absorb(&mut self, document: &str, capture: &str, doc: &FlowsDoc) {
        self.absorb_with_sut(document, capture, doc, None);
    }

    /// [`Census::absorb`] with every hit placed on a side by `sut`. The set
    /// is recorded on the census so the report says what placed its sides;
    /// a census is one set's — a second, different set is refused.
    pub fn absorb_with_sut(
        &mut self,
        document: &str,
        capture: &str,
        doc: &FlowsDoc,
        sut: Option<&SutSet>,
    ) {
        if let Some(sut) = sut {
            match &self.sut {
                None => self.sut = Some(sut.clone()),
                Some(mine) => assert_eq!(mine, sut, "one census, one SUT set"),
            }
        }
        self.documents += 1;
        self.captures.insert(capture.to_string());
        self.groups += doc.groups.len() as u64;
        self.legs += doc.legs.len() as u64;
        self.messages += doc.legs.iter().map(|l| l.msgs.len() as u64).sum::<u64>();
        self.one_message_legs +=
            doc.legs.iter().filter(|l| l.opening_request_set_aside).count() as u64;
        let stats = &doc.flow_stats;
        add_set_aside(&mut self.parse_failed_by_reason, &stats.parse_failed_by_reason, capture);
        add_set_aside(&mut self.header_failed_by_reason, &stats.header_failed_by_reason, capture);
        let scan = scan_sut(doc, sut);
        // Each detector brings its own denominators; the census only adds them
        // up under the token the detector counted them against.
        for (token, population) in scan.population {
            let tally = self.rules.entry(token.to_string()).or_default();
            tally.occasions += population.occasions;
            tally.decided += population.decided;
        }
        let mut seen: BTreeSet<&'static str> = BTreeSet::new();
        for hit in scan.hits {
            let token = hit.rule.token();
            let tally = self.rules.entry(token.to_string()).or_default();
            tally.hits += 1;
            if seen.insert(token) {
                tally.documents += 1;
            }
            *tally.by_role.entry(hit.emitter_role.token().to_string()).or_default() += 1;
            if !hit.side.is_unattributed() {
                *tally.by_side.entry(hit.side.token().to_string()).or_default() += 1;
            }
            if hit.relayed {
                tally.relayed += 1;
            }
            *tally.buckets.entry(bucket_of(&hit.evidence).to_string()).or_default() += 1;
            self.hits.push(LocatedHit {
                document: document.to_string(),
                capture: capture.to_string(),
                hit,
            });
        }
    }

    /// Record a document that could not be read.
    pub fn fail(&mut self, document: &str, reason: String) {
        self.failures.push(ReadFailure { document: document.to_string(), reason });
    }

    /// Fold another census in — the shape a parallel sweep merges with.
    pub fn merge(&mut self, other: Census) {
        self.documents += other.documents;
        self.captures.extend(other.captures);
        self.groups += other.groups;
        self.legs += other.legs;
        self.messages += other.messages;
        self.one_message_legs += other.one_message_legs;
        for (token, tally) in other.rules {
            let mine = self.rules.entry(token).or_default();
            mine.hits += tally.hits;
            mine.documents += tally.documents;
            mine.occasions += tally.occasions;
            mine.decided += tally.decided;
            mine.relayed += tally.relayed;
            for (role, n) in tally.by_role {
                *mine.by_role.entry(role).or_default() += n;
            }
            for (side, n) in tally.by_side {
                *mine.by_side.entry(side).or_default() += n;
            }
            for (bucket, n) in tally.buckets {
                *mine.buckets.entry(bucket).or_default() += n;
            }
        }
        for (mine, theirs) in [
            (&mut self.parse_failed_by_reason, other.parse_failed_by_reason),
            (&mut self.header_failed_by_reason, other.header_failed_by_reason),
        ] {
            for (reason, tally) in theirs {
                let row = mine.entry(reason).or_default();
                row.messages += tally.messages;
                row.captures.extend(tally.captures);
            }
        }
        self.deactivated.extend(other.deactivated);
        self.hits.extend(other.hits);
        self.failures.extend(other.failures);
        if self.sut.is_none() {
            self.sut = other.sut;
        }
    }

    /// Put the sweep's output in a stable order, so two runs over one corpus
    /// produce byte-identical reports whatever order the workers finished in.
    pub fn sort(&mut self) {
        self.hits.sort_by(|a, b| {
            (&a.capture, &a.document, a.hit.rule, a.hit.leg, a.hit.evidence.anchor()).cmp(&(
                &b.capture,
                &b.document,
                b.hit.rule,
                b.hit.leg,
                b.hit.evidence.anchor(),
            ))
        });
        self.failures.sort_by(|a, b| a.document.cmp(&b.document));
    }

    /// The human summary, one block per rule.
    pub fn summary(&self) -> String {
        self.render(false)
    }

    /// The summary over the rules that had an occasion: what a review of a
    /// few calls under the whole vocabulary reads, where most rules never
    /// came due.
    pub fn summary_measured(&self) -> String {
        self.render(true)
    }

    fn render(&self, measured_only: bool) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "scanned {} document(s): {} group(s), {} leg(s), {} message(s); {} unreadable\n",
            self.documents,
            self.groups,
            self.legs,
            self.messages,
            self.failures.len()
        ));
        if self.one_message_legs > 0 {
            out.push_str(&format!("legs judged on one message only: {}\n", self.one_message_legs));
        }
        for (token, tally) in &self.rules {
            if measured_only && tally.occasions == 0 {
                continue;
            }
            out.push_str(&format!(
                "{token}: {} hit(s) in {} document(s)\n  \
                 {} occasion(s) → {} the capture could decide → {} violation(s)\n",
                tally.hits, tally.documents, tally.occasions, tally.decided, tally.hits
            ));
            if tally.hits == 0 {
                continue;
            }
            for (role, n) in &tally.by_role {
                out.push_str(&format!("  emitter {role}: {n}\n"));
            }
            for (side, n) in &tally.by_side {
                out.push_str(&format!("  side {side}: {n}\n"));
            }
            out.push_str(&format!(
                "  originated {} / relayed onward {}\n",
                tally.hits - tally.relayed,
                tally.relayed
            ));
            for (bucket, n) in &tally.buckets {
                out.push_str(&format!("  {bucket}: {n}\n"));
            }
        }
        for (level, table) in [
            ("refused", &self.parse_failed_by_reason),
            ("header failed", &self.header_failed_by_reason),
        ] {
            if table.is_empty() {
                continue;
            }
            out.push_str(&format!("set aside, {level}: message(s), capture(s), reason\n"));
            for (reason, tally) in table {
                out.push_str(&format!("  {} {} {reason}\n", tally.messages, tally.captures.len()));
            }
        }
        out
    }
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Add one document's `by_reason` counts, from `capture`, to `table`.
fn add_set_aside(
    table: &mut BTreeMap<String, SetAsideTally>,
    by_reason: &BTreeMap<String, u64>,
    capture: &str,
) {
    for (reason, &n) in by_reason {
        let row = table.entry(reason.clone()).or_default();
        row.messages += n;
        row.captures.insert(capture.to_string());
    }
}

/// Which distribution bucket a hit falls in — the rule's own measure, named so
/// the report needs no legend.
fn bucket_of(evidence: &Evidence) -> &'static str {
    match evidence {
        Evidence::Cancelled { gap_us, .. } => match gap_us {
            0..=999 => "gap <1ms",
            1_000..=9_999 => "gap <10ms",
            _ => "gap >=10ms",
        },
        Evidence::Unacked(rfc_rules::Unacked { window_us, .. }) => match window_us {
            0..=1_999_999 => "window <2s",
            2_000_000..=9_999_999 => "window <10s",
            _ => "window >=10s",
        },
        // What the leg did NEXT, which is what a reader weighs an absence by.
        Evidence::NoAck(NoAck { retransmits, bye_after_us, .. }) => {
            match (retransmits, bye_after_us) {
                (1.., _) => "the UAS reran its 2xx ladder",
                (0, Some(_)) => "torn down un-ACKed",
                (0, None) => "the dialog went silent",
            }
        }
        // What the emitter had already done with the transaction it cancelled.
        Evidence::LateCancel(late) => match late.since_final_us {
            0..=99_999 => "cancel <100ms after the final",
            100_000..=999_999 => "cancel <1s after the final",
            _ => "cancel >=1s after the final",
        },
        // WHAT about the plan changed, which is what a reader weighs the
        // divergence by: the stream table, where the media goes, or what rides
        // it.
        Evidence::SecondAnswerDiverged(SecondAnswerDiverged {
            first_plan, second_plan, ..
        }) => {
            if first_plan.len() != second_plan.len() {
                "the stream count changed"
            } else if first_plan.first() != second_plan.first() {
                "the connection address moved"
            } else {
                "a stream's port or formats changed"
            }
        }
        Evidence::UnackedReject(UnackedReject { .. }) => "non-2xx final never acked",
        // Not census rules (RuleId::WIRE) — no capture hit carries these yet,
        // so each names its own measure and no bucket of theirs is counted.
        Evidence::Uncleared(_) => "uncleared",
        Evidence::UnknownRack { .. } => "rack names no known invite",
        Evidence::Overlapping { .. } => "provisionals overlapped",
        Evidence::RseqGap { .. } => "rseq gap",
        Evidence::OutOfOrderRack { .. } => "rack out of order",
        Evidence::MultipleFinals { .. } => "finals disagreed",
        Evidence::CancelRouteDiverged { .. } => "cancel route diverged",
        Evidence::EagerCancel { .. } => "cancel before any provisional",
        Evidence::CseqReused { .. } => "in-dialog cseq reused",
        Evidence::CseqNotContiguous { .. } => "in-dialog cseq not contiguous",
        Evidence::ResponseCseqUnmatched { .. } => "response cseq off its transaction",
        Evidence::AckCseqUnmatched(AckCseqUnmatched { .. }) => "ack cseq names no invite",
        Evidence::MidDialogUriChanged { .. } => "in-dialog uri rewritten",
        Evidence::MidDialogRouteDiverged { .. } => "in-dialog route set not reproduced",
        Evidence::MidDialogWireTargetDiverged { .. } => "sent past the derived destination",
        Evidence::MidDialogRemoteTargetDiverged { .. } => "request-uri off the remote target",
        Evidence::RecordRouteMisplaced { .. } => "record-route off a dialog-creating response",
        Evidence::RportNotEchoed { echoed_port: Some(_), .. } => "rport names another port",
        Evidence::RportNotEchoed { .. } => "rport not echoed",
        Evidence::ResponseDestinationDiverged { .. } => "sent past the Via target",
        Evidence::CapabilitiesNotAdvertised { .. } => "allow/supported not advertised",
        Evidence::ExtraTryingForwarded { .. } => "downstream 100 forwarded",
        Evidence::UnknownDialogRequest(UnknownDialogRequest { method, to_tag, .. })
            if method.eq_ignore_ascii_case("BYE") && to_tag.is_empty() =>
        {
            "bye without a to tag served"
        }
        Evidence::UnknownDialogRequest(_) => "in-dialog request for an unknown dialog",
        Evidence::RejectionNotIssued { .. } => "unrecognised method or extension served",
        Evidence::ResponseHeadersMissing { .. } => "response carries none of the headers it owes",
        Evidence::NoTargetFinal { .. } => "error final without forwarding",
        Evidence::AckRequireNotSubset(AckRequireNotSubset { .. }) => {
            "ack requires more than its invite"
        }
        Evidence::AckRouteDiverged(AckRouteDiverged { .. }) => "ack route diverged",
        Evidence::StrictRouteNotRewritten { .. } => "strict route not rewritten on forward",
        Evidence::RegisterCarriesRoute { .. } => "register carries a route set",
        Evidence::ConcurrentRegister { .. } => "register raced an unanswered one",
        Evidence::ConcurrentReInvite { .. } => "re-invite raced a pending one",
        Evidence::ByeOffDialog { early_dialog: false, .. } => "bye names no dialog",
        Evidence::ByeOffDialog { early_dialog: true, .. } => "callee byed an early dialog",
        Evidence::OverlappingReInvite { .. } => "re-invite overlapped its own prior one",
        Evidence::TryingNotSentInGrace { .. } => "no 100 trying inside the grace",
        Evidence::AbandonedReInvite { .. } => "re-invite drew a provisional and no final",
        Evidence::LateProvisional { .. } => "provisional after the final",
        Evidence::Unreliable1xx { .. } => "provisional not sent reliably",
        Evidence::UnsolicitedReliable1xx { .. } => "reliable provisional without opt-in",
        Evidence::InDialogReliable1xx { .. } => "reliable provisional on an in-dialog request",
        Evidence::PrackAbsorbed { .. } => "unmatched prack absorbed",
        Evidence::PrackAnsweredWrongly { .. } => "prack answered off its rseq state",
        Evidence::AnsweredOverUnackedOffer { .. } => "2xx over an unacked reliable offer",
        Evidence::Reliable1xxAfterFinal { .. } => "new reliable provisional after the final",
        Evidence::PrackedTrying { .. } => "prack of a 100 trying",
        Evidence::PrackWithoutAnswer { .. } => "prack of an offer carries no answer",
        Evidence::EarlyOfferUnready(e) => match e.role.as_str() {
            "caller" => "caller's early update offer before the reliable answer",
            _ => "callee's early update offer before its prack",
        },
        Evidence::UpdateRefusalOwed(u) => match u.owed_status {
            491 => "update offer over own unanswered offer not refused 491",
            _ => "update offer over a pending one not refused 500",
        },
        Evidence::PendinglessRefusal(_) => "491 to a bodyless update with nothing pending",
        Evidence::RetryInsideBackoff(_) => "owner's retry inside the 491 back-off",
        Evidence::PrackAfterFailure(p) => match p.since_ack_us {
            0..=99_999 => "prack <100ms after acking the failure",
            _ => "prack >=100ms after acking the failure",
        },
        Evidence::AckBodyOnClosedRound(AckBodyOnClosedRound { .. }) => {
            "ack body on a completed round"
        }
        Evidence::OfferLeftUnanswered(OfferLeftUnanswered { .. }) => "offer left unanswered",
        Evidence::DelayedOfferUnanswered(DelayedOfferUnanswered { .. }) => {
            "delayed offer left unanswered in the ack"
        }
        Evidence::AnswerStreamRetyped(AnswerStreamRetyped { .. }) => {
            "answer re-typed an offered stream"
        }
        Evidence::AnswerFormatsDisjoint { .. } => "answer kept a stream on no offered codec",
        Evidence::SdpOriginDiverged(SdpOriginDiverged { same_session: false, .. }) => {
            "sdp origin names another session"
        }
        Evidence::SdpOriginDiverged(SdpOriginDiverged { same_session: true, .. }) => {
            "sdp sess-version off its changes"
        }
        Evidence::OfferWhilePending(OfferWhilePending { .. }) => "offer over an unanswered one",
        Evidence::AnswerMLineCountDiffers(AnswerMLineCountDiffers { .. }) => {
            "answer stream count off the offer's"
        }
        Evidence::AnswerTLineDiffers(AnswerTLineDiffers { .. }) => "answer t= line off the offer's",
        Evidence::AnswerMediaTypeMismatched(AnswerMediaTypeMismatched { .. }) => {
            "answer media type off the offer's"
        }
        Evidence::DirectionPairInvalid(DirectionPairInvalid { .. }) => {
            "answer direction the offer's does not admit"
        }
        Evidence::RejectedStreamWithoutFormat(RejectedStreamWithoutFormat { .. }) => {
            "rejected stream lists no format"
        }
        Evidence::ReOfferStreamsDropped(ReOfferStreamsDropped { .. }) => {
            "re-offer dropped a stream slot"
        }
        Evidence::ZeroPortResurrected { .. } => "answer revived a disabled stream",
        Evidence::PayloadTypeRemapped(PayloadTypeRemapped { .. }) => {
            "payload type rebound mid-call"
        }
        Evidence::RelayedPlanDiverged { .. } => "relay legs at rest on different session plans",
        Evidence::RequiredHeaderAbsent { .. } => "a header the message owed is absent",
        Evidence::ForbiddenHeaderPresent { .. } => "a header the message may not state",
        Evidence::HeaderValueRejected { .. } => "a header value no reader accepts",
        Evidence::ResponseViaDiverged { .. } => "response via stack off its request's",
        Evidence::ResponseCseqPhantom { .. } => "response cseq names no sent request",
        Evidence::DialogTagForeign { .. } => "in-dialog tag the taker never minted",
        Evidence::DialogRemoteTagForeign { .. } => "in-dialog from-tag naming no confirmed dialog",
        Evidence::PeerUriRewritten { .. } => "peer uri rewritten mid-dialog",
        Evidence::DialogCallIdChanged { .. } => "call-id changed mid-dialog",
        Evidence::CancelUriDiverged(CancelUriDiverged { .. }) => "cancel uri off its invite's",
        Evidence::CancelBranchUnmatched(CancelBranchUnmatched { .. }) => {
            "cancel branch names no open invite"
        }
        Evidence::UasTagFlipped { .. } => "uas to-tag flipped on its transaction",
        Evidence::Reliable1xx { .. } => "1xx reliability markers do not add up",
        Evidence::SdpBodyRejected { .. } => "sdp body no reader accepts",
        Evidence::HeldAndRejectedStreams(HeldAndRejectedStreams { .. }) => {
            "stream held and rejected at once"
        }
        // Which retransmitting class re-composed its rung — the measure a reader
        // weighs a divergence by, since each class is one emitter code path.
        Evidence::RungDiverged { class, .. } => {
            RungClass::from_label(class).map_or("rung diverged", RungClass::label)
        }
        Evidence::UnnotifiedSubscription(UnnotifiedSubscription { .. }) => {
            "accepted refer never notified"
        }
        Evidence::NotifyAfterEnd(NotifyAfterEnd { ended_status: 0, .. }) => {
            "notify after a terminated notify"
        }
        Evidence::NotifyAfterEnd(NotifyAfterEnd { .. }) => {
            "notify after a final that removed the subscription"
        }
        Evidence::NotifyUnsubscribed(NotifyUnsubscribed { ended_msg: Some(_), .. }) => {
            "notify on an ended subscription accepted"
        }
        Evidence::NotifyUnsubscribed(NotifyUnsubscribed { .. }) => {
            "notify naming no subscription accepted"
        }
        Evidence::InfoPackageUnlisted(InfoPackageUnlisted { .. }) => {
            "info for an unlisted package accepted"
        }
        Evidence::TwoXxRungMissed(_) => "2xx not re-sent before its ack",
        Evidence::RequestCopiedAfterFinal(_) => "request copied after its final",
    }
}

#[cfg(test)]
mod tests;
