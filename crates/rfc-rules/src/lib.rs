//! RFC-violation rules over an observed SIP wire — the ONE home for this
//! knowledge. A rule body here is written once against the wire model in
//! [`wire`] and consumed by two adapters: the capture-side census
//! (`sip_pcap::rfc`, reading pcap flows documents) and the live recorded-trace
//! audit (`sip_net_testkit::rfc_audit`, reading the harness event channel). What
//! differs between those consumers is OBSERVATION POLICY — how the stream was
//! seen, whether the recording is complete, what to do with an undecidable or
//! relay-attributed finding — and all of it is data on the model
//! ([`wire::Observation`], [`verdict::Decision`], `Finding::relayed`), never a
//! property of which module a rule happens to live in.
//!
//! **A rule decides an OCCASION three ways** ([`verdict::Decision`]):
//! violated with evidence, compliant, or undecidable — and the population
//! contract `hits ⊆ decided ⊆ occasions` makes the cost of conservatism
//! visible on every report. Consumers choose their policy over `Undecidable`
//! (the census under-reports; the live gate may still fail hard) — the rule
//! itself only ever states what the wire proves.
//!
//! **Loss is explained, never judged** ([`loss`]): a rule never sees a lost
//! copy. Where a live finding may rest on one, the adapter asks the
//! explanation of that question over the loss facts its provider recorded
//! beside the stream (ADR-0071).
//!
//! Adding or editing a rule: the crate's `README.md`.

pub mod loss;
pub mod registry;
pub mod rules;
pub mod verdict;
pub mod wire;

pub use registry::RuleId;
pub use verdict::{
    Decision, Evidence, Finding, Population, RelayedPlan, RemoteTargetDiverged, StreamsRevived,
    Unacked, UnknownDialogRequest,
};
pub use wire::{Endpoint, Kind, Msg, Observation, WireView};

/// Every declared rule, in [`RuleId::ALL`] order.
pub fn all_rules() -> impl Iterator<Item = &'static registry::Rule> {
    RuleId::ALL.iter().map(|id| id.rule())
}

/// Every rule the adapters run ([`RuleId::active`]), in [`RuleId::ALL`] order.
pub fn active_rules() -> impl Iterator<Item = &'static registry::Rule> {
    RuleId::active().map(|id| id.rule())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every family row is one rule of [`RuleId::ALL`], and no id is declared
    /// twice.
    #[test]
    fn every_rule_with_a_body_is_registered_once() {
        let mut registered: Vec<RuleId> =
            rules::FAMILIES.iter().flat_map(|f| f.iter()).map(|r| r.id).collect();
        registered.sort();
        let before = registered.len();
        registered.dedup();
        assert_eq!(before, registered.len(), "a rule is registered twice");
        let mut declared = RuleId::ALL.to_vec();
        declared.sort();
        assert_eq!(registered, declared);
    }

    /// The rules judging one message alone are the ones flagged so, read off
    /// their bodies; the families' fixtures check each one with
    /// `registry::judged_alone`.
    #[test]
    fn the_one_message_rules_are_the_flagged_ones() {
        let flagged: Vec<&str> =
            all_rules().filter(|r| r.one_message).map(|r| r.id.token()).collect();
        assert_eq!(
            flagged,
            [
                "bad-info-package-recv-info",
                "branch-prefix",
                "c0-port-non-zero",
                "cancel-cseq-method",
                "contact-presence",
                "content-length",
                "content-type",
                "from-tag-presence",
                "info-inside-dialog",
                "max-forwards",
                "no-100rel-require-on-non-invite",
                "no-contact-on-bye",
                "no-record-route-from-ua",
                "notify-event-and-state",
                "refer-notify-sipfrag",
                "refer-one-refer-to",
                "refer-terminated-reason",
                "register-no-route-set",
                "reliable-1xx-headers",
                "sdp-body-parseable",
                "subscription-state-expires",
                "to-tag-presence",
            ]
        );
    }

    /// A deactivated rule is listed once and stays declared, its token still
    /// read; the active rules are the rest.
    #[test]
    fn a_deactivated_rule_stays_declared_and_leaves_the_active_set() {
        let mut off: Vec<RuleId> = registry::DEACTIVATED.iter().map(|d| d.id).collect();
        off.sort();
        let listed = off.len();
        off.dedup();
        assert_eq!(listed, off.len(), "a rule is deactivated twice");
        for id in &off {
            assert!(RuleId::ALL.contains(id));
            assert_eq!(id.token().parse::<RuleId>().unwrap(), *id);
            assert!(active_rules().all(|r| r.id != *id), "{id} is still active");
        }
        assert_eq!(RuleId::active().count() + off.len(), RuleId::ALL.len());
    }

    /// Every token round-trips, and no two rules share one.
    #[test]
    fn tokens_are_unique_and_parse_back() {
        let mut tokens: Vec<&str> = RuleId::ALL.iter().map(|r| r.token()).collect();
        tokens.sort_unstable();
        let before = tokens.len();
        tokens.dedup();
        assert_eq!(before, tokens.len(), "two rules share a token");
        for rule in RuleId::ALL {
            assert_eq!(rule.token().parse::<RuleId>().unwrap(), *rule);
        }
    }
}
