//! RFC 3261 §12.1.1, RFC 3311 Table 1 — the responses that state the UAS's
//! Contact.

use sip_message::sniff;

use crate::verdict::{Decision, Evidence, Finding, RuleId};
use crate::wire::WireView;

use super::super::charge::charge;
use super::super::sides::Sides;
use super::super::Obligation;

/// **§12.1.1 — a response that establishes a dialog, or answers a target
/// refresh, states the UAS's Contact.** "The UAS MUST add a Contact header
/// field to the response": it is the remote target the UAC sends the dialog's
/// later requests to, the ACK for a 2xx included. Three responses owe it:
///
///   - a 101–199 with a To tag answering an INVITE that carried none: it
///     creates an early dialog (§12.1). A tagged 1xx to a re-INVITE creates
///     nothing and is no occasion;
///   - a 2xx to an INVITE, initial or re-INVITE (§12.1.1, §13.3.1.4, §14.2);
///   - a 2xx to an UPDATE (RFC 3311 Table 1, `m`).
///
/// Table 2 marks Contact `o` on every INVITE 1xx, untagged ones included;
/// §12.1.1 states the duty of the one that establishes a dialog, and wins.
///
/// The occasion is ONE fresh response the endpoint sent. Charges the sender. A
/// 1xx whose INVITE this vantage never carried is `Undecidable`: whether the
/// INVITE was tagged is what decides it.
pub struct ContactOnDialogResponse;

impl Obligation for ContactOnDialogResponse {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let sides = Sides::of(wire.msgs);
        let mut out = Vec::new();
        for (mi, msg) in wire.msgs.iter().enumerate() {
            let Some(status) = msg.status().filter(|_| !msg.repeat) else { continue };
            let finding = |d| charge(RuleId::ContactOnDialogResponse, msg, mi, d);
            let method = msg.cseq_method.as_str();
            let early = (101..200).contains(&status)
                && method.eq_ignore_ascii_case("INVITE")
                && msg.to_tag.as_deref().is_some_and(|t| !t.is_empty());
            let answers_refresh = (200..300).contains(&status)
                && (method.eq_ignore_ascii_case("INVITE") || method.eq_ignore_ascii_case("UPDATE"));
            if !(early || answers_refresh) {
                continue;
            }
            if early {
                let Some(invite) = sides.request_of(msg) else {
                    out.push(finding(Decision::Undecidable(
                        "no request on this transaction at this vantage",
                    )));
                    continue;
                };
                if invite.to_tag.as_deref().is_some_and(|t| !t.is_empty()) {
                    continue;
                }
            }
            let Some(head) = msg.head.as_deref() else {
                out.push(finding(Decision::Undecidable("no header block at this vantage")));
                continue;
            };
            out.push(finding(if sniff::has_header(head, "Contact") {
                Decision::Compliant
            } else {
                Decision::Violated(Evidence::RequiredHeaderAbsent {
                    absent_msg: mi,
                    absent_hop: msg.hop,
                    absent_ts_us: msg.at_us,
                    on: status.to_string(),
                    header: "Contact".to_string(),
                })
            }));
        }
        out
    }
}
