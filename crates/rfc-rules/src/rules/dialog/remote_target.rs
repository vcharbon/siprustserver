//! RFC 3261 §12.2.1.1: an in-dialog request is addressed to the dialog's
//! remote target.

use sip_message::sniff;

use crate::rules::Obligation;
use crate::verdict::{Decision, Evidence, Finding, RemoteTargetDiverged, RuleId};
use crate::wire::WireView;

use super::reading::{Reading, Sent};

/// **§12.2.1.1 — an in-dialog request's Request-URI is the remote target.**
/// "If the route set is empty, the UAC MUST place the remote target URI into
/// the Request-URI." The remote target is the Contact URI the peer stated: on
/// the INVITE the UAS answers with a dialog-creating response (§12.1.1), on
/// the dialog-creating response for the UAC (§12.1.2), and on each target
/// refresh since (§12.2.1.2 / §12.2.2, as RFC 6141 §4.6-4.7 time it).
///
/// **The Request-URI reproduces the target as §19.1.4 compares URIs**: order,
/// case and escaping are free, and no parameter is left out on either side,
/// so a Request-URI that drops or adds one names a contact the peer never
/// stated.
///
/// The occasion is ONE in-dialog request the agent sent, other than the
/// dialog-creating INVITE and CANCEL, judged against the target the agent held
/// when it went; an ACK is judged only where it acknowledges a 2xx the agent
/// took on that dialog. Charges the sender. A dialog behind a strict first
/// route is [`MidDialogRoute`](super::MidDialogRoute)'s alone.
///
/// **More than one URI may be owed.** A refresh the agent took and has not
/// settled leaves the current target and the refresh's Contact, and a later
/// copy of the 2xx that fixed the target naming another Contact leaves both.
/// A target no message at this vantage fixed settles nothing, and neither does
/// a mismatch while the dialog is still early at the agent, where a later
/// provisional may name another contact: both are `Undecidable`.
pub struct MidDialogRemoteTarget;

impl Obligation for MidDialogRemoteTarget {
    fn eval(&self, wire: &WireView<'_>) -> Vec<Finding> {
        let seen = Reading::of(wire.msgs);
        let mut out = Vec::new();
        for req in seen.requests.iter().filter(|r| owes_remote_target(r)) {
            let finding = |decision| req.finding(RuleId::MidDialogRemoteTarget, decision);
            let Some(target) = req.dialog.remote_target.as_deref() else {
                out.push(finding(Decision::Undecidable("no remote target at this vantage")));
                continue;
            };
            let Some(head) = wire.msgs[req.msg].head.as_deref() else {
                out.push(finding(Decision::Undecidable("no header block at this vantage")));
                continue;
            };
            let Some(request_uri) = sniff::request_uri(head) else {
                out.push(finding(Decision::Undecidable("no readable Request-URI at this vantage")));
                continue;
            };
            if req.dialog.names_target(&request_uri) {
                out.push(finding(Decision::Compliant));
                continue;
            }
            if req.dialog.early() {
                out.push(finding(Decision::Undecidable("the dialog is still early at its sender")));
                continue;
            }
            out.push(finding(Decision::Violated(Evidence::MidDialogRemoteTargetDiverged(
                RemoteTargetDiverged {
                    remote_target_msg: req.msg,
                    remote_target_hop: req.hop,
                    remote_target_ts_us: req.ts_us,
                    method: req.method.to_string(),
                    request_uri,
                    remote_target: target.to_string(),
                },
            ))));
        }
        out.sort_by_key(|f| f.anchor);
        out
    }
}

/// `req` is an in-dialog request §12.2.1.1 addresses to the remote target:
/// not the dialog-creating INVITE, not a CANCEL (§9.1), not an ACK to a non-2xx
/// (§17.1.1.3), and not one behind a strict first route.
fn owes_remote_target(req: &Sent<'_>) -> bool {
    let ack = req.method.eq_ignore_ascii_case("ACK");
    req.in_dialog
        && !req.initial_invite
        && !req.method.eq_ignore_ascii_case("CANCEL")
        && (!ack || req.dialog.invite_2xx_taken.contains(&req.cseq))
        && req.dialog.route_set.first().is_none_or(|r| r.loose)
}
