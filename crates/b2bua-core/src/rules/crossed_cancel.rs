//! What the BYE that takes a CANCEL's place states: the one that ends a dialog a
//! 2xx opened although its INVITE was cancelled (RFC 3261 §9.1, §13.2.2.4). A
//! turn's BYE and the one the transaction layer builds from a seed state the same
//! where no rewrite point is set. One set is not handed the latter (ADR-0078), which
//! then states the `Reason` lines alone.

use b2bua_sdk::rule_call::RuleCall;
use call::{Call, Leg, LegKind};
use sip_message::header::HeaderName;
use sip_message::SipHeader;

use super::stated_headers;
use crate::config::B2buaConfig;

/// The reason the rule `cancel-200-crossing` gives the CDR's event of the 2xx, an
/// answer of the callee's alone, and of that BYE.
pub(crate) const CANCEL_CROSSING: &str = "cancel_crossing";

/// The `Reason` lines (RFC 3326 §2) of that BYE on `leg`: the ones the CANCEL this
/// stack sent its INVITE carried; where it sent none or it stated none, the
/// deployment's default own cause, whatever ended the call, a CANCEL stating no
/// cause of its own; none toward a media leg.
pub(crate) fn reason_lines(call: RuleCall<'_>, leg: &Leg, config: &B2buaConfig) -> Vec<SipHeader> {
    if call::helpers::leg_kind(leg) == LegKind::Media {
        return Vec::new();
    }
    let cancelled = call.cancel_reason_sent(&leg.leg_id);
    if cancelled.is_empty() {
        let own = config.own_release_reason.as_deref().map(|own| SipHeader {
            name: HeaderName::Reason.as_wire_str().into(),
            value: own.into(),
        });
        return own.into_iter().collect();
    }
    let line =
        |(name, value): (String, String)| SipHeader { name: name.into(), value: value.into() };
    cancelled.into_iter().map(line).collect()
}

/// Every line past the dialog's own of that BYE on `leg`, a leg of `call`: its
/// `Reason` lines (RFC 3326 §2), then, where `config` sets no rewrite point, the call's
/// stated headers ([`stated_headers`]).
pub fn bye_lines(call: &Call, leg: &Leg, config: &B2buaConfig) -> Vec<SipHeader> {
    let reasons = reason_lines(RuleCall::new(call), leg, config);
    if config.outbound_rewrite.is_some() {
        return reasons;
    }
    stated_headers::on_bye_lines(call, &leg.leg_id, reasons)
}

#[cfg(test)]
mod tests;
