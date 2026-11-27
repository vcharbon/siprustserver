//! The release of a fork straggler's 2xx (RFC 3261 §13.2.2.4): a 2xx under a
//! To-tag no live dialog of an already confirmed b-leg carries is ACKed and
//! its dialog BYEd, once per straggler; a repeat is re-ACKed with the same ACK
//! while it is owed one (ADR-0057 §10).
//! The straggler is a retired dialog of the leg ([`call::DialogState::Retired`]): its
//! INVITE record keeps the ACK's branch and bytes, and the BYE, continuing its own
//! sequence, is a request record of its own until it settles (ADR-0055 §2).

use call::{Call, Dialog, DialogState, InviteExchange, Leg, RetainedEmission};
use sip_message::generators::{self, GenerateAckFor2xxOpts};
use sip_message::SipHeader;

use crate::effects::{
    HandlerEffects, OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance,
};
use crate::rules::relay;
use b2bua_sdk::model::RuleContext;

use super::dialog_track::{contact_uri, uac_route_set};
use super::teardown::{is_media, own_release_reason, Relayed};
use super::ActionExecutor;

impl ActionExecutor<'_> {
    /// ACK the straggler 2xx the current event carries on `leg_id` and BYE its
    /// dialog the first time it arrives, stating [`straggler_release_reason`];
    /// re-ACK a later copy while one is owed ([`re_ack_released`]).
    ///
    /// A delayed offer (§13.2.1: the leg's INVITE carried none) puts the offer
    /// in the 2xx, and the ACK MUST answer it (§13.2.2.4): the answer rejects
    /// every stream (RFC 3264 §6, port 0), the least a dialog about to be
    /// BYEd can commit to, in the session the fork's dialog carries: the
    /// INVITE's (§8), under the origin this stack owns where it owns one
    /// ([`relay::own_on_released_dialog`]). Where a reliable provisional of
    /// the straggler's dialog carried the offer, its PRACK answered it and
    /// the ACK is bare (RFC 3262 §5).
    pub(super) fn release_straggler(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        ctx: &RuleContext,
        leg_id: &str,
    ) {
        let Some(resp) = ctx.response() else { return };
        let Some(tag) = resp.to().tag().map(str::to_string) else {
            return;
        };
        let marks = self.marks(call);
        let Some(leg) = call.b_legs.iter().find(|l| l.leg_id == leg_id) else { return };
        let Some(invite) = leg.outbound_invite().cloned() else { return };
        let dialled = leg.dialled_on_dialog();
        let invite_cseq = resp.cseq().seq();
        // The losing fork's own record keeps the sequence it spent; a tag that
        // never rang starts from the INVITE (RFC 3261 §12.2.1.1).
        let mut straggler = match call::helpers::callee_dialog(leg, &tag) {
            Some(d) => d.clone(),
            None => {
                let mut d = Dialog::new(
                    invite.our_tag,
                    tag.clone(),
                    DialogState::Retired,
                    i64::from(invite_cseq),
                );
                d.sent_invite = dialled;
                d
            }
        };
        straggler.our_cseq = straggler.our_cseq.max(i64::from(invite_cseq));
        if let Some(target) = contact_uri(resp.contacts()) {
            straggler.remote_target = target;
        }
        straggler.route_set = self.dialog_route_set(uac_route_set(resp), &call.call_ref, leg_id);
        if let Some(released) =
            call::helpers::sent_exchange(&straggler).filter(|x| x.emitted_ack.is_some())
        {
            return re_ack_released(fx, released, &tag, leg_id);
        }
        let released = call::helpers::sent_exchange(&straggler).and_then(|x| x.ack_branch.clone());
        let offered_reliably = relay::offered_reliably(call, leg_id, &tag, i64::from(invite_cseq));
        let answer = (!relay::acked_invite_carries_offer(leg, &straggler) && !offered_reliably)
            .then(|| resp.sdp())
            .flatten()
            .and_then(|offer| {
                let origin = relay::next_origin_in_dialog(leg, &tag);
                sip_message::sdp_answer::reject_offer(
                    offer,
                    &sip_message::BuildHeldSdpOptions {
                        local_ip: self.config.home_address(leg.home.as_deref()).0.to_string(),
                        now_ms: self.now_ms,
                    },
                )
                .and_then(|bytes| relay::in_dialog_session(bytes, origin.as_deref()))
            })
            .map(|answer| relay::own_on_released_dialog(call, leg, &mut straggler, answer));
        let ack_branch = released.clone().unwrap_or_else(|| self.turn.ids.new_branch());
        let dialog = relay::to_gen_dialog(leg, &straggler);
        let opts = GenerateAckFor2xxOpts {
            via: Some(relay::leg_via_on(
                (self.config, leg.home.as_deref()),
                marks,
                leg_id,
                None,
                ack_branch.clone(),
            )),
            cseq: Some(invite_cseq),
            content_type: answer.is_some().then(relay::sdp),
            body: answer.unwrap_or_default(),
            ..Default::default()
        };
        let ack = match generators::generate_ack_for_2xx(None, &dialog, &opts) {
            Ok(ack) => ack,
            Err(e) => return relay::unbuilt(&call.call_ref, leg_id, "ACK", &e),
        };
        let dest = relay::target_dest(&dialog.remote_target);
        let (ack, dest) =
            relay::apply_b_leg_egress(self.config, leg_id, &dialog.route_set, ack, dest);
        let retained = RetainedEmission::on_trigger(
            ack.image().to_vec(),
            dest.clone(),
            call::Repeated::request("ACK"),
        );
        fx.outbound.push(OutboundSipEffect {
            body: OutboundBody::Request(ack),
            mode: OutboundTxnMode::Raw,
            destination: dest,
            label: format!("ACK (fork straggler {tag}) → {leg_id}"),
            leg_id: Some(leg_id.to_string()),
            provenance: Provenance::Authored,
            from_leg: None,
        });
        if released.is_some() {
            return;
        }
        let (reason, relayed) = straggler_release_reason(ctx, leg, leg_id);
        let Some(bye) = self.bye_on_dialog(marks, leg, &straggler, reason, relayed, None) else {
            return;
        };
        straggler.our_cseq = straggler.next_cseq();
        let ack_cseq = i64::from(invite_cseq);
        let exchange = straggler
            .sent_invite
            .get_or_insert_with(|| call::RequestRecord::dialled_on_dialog(ack_cseq))
            .invite
            .get_or_insert_with(Default::default);
        exchange.ack_branch = Some(ack_branch);
        exchange.emitted_ack = Some(retained);
        exchange.emitted_ack_at_ms = Some(self.now_ms);
        // Retired with the requests still open in it, whose finals still reach
        // their originators (§8.1.3.3).
        straggler.state = DialogState::Retired;
        let id = straggler.id();
        call::helpers::update_leg(call, leg_id, |l| l.dialogs.insert(straggler));
        self.record_own_effect(call, leg_id, &id, &bye);
        fx.outbound.push(bye);
    }
}

/// The `Reason` (RFC 3326 §2) on the BYE ending a straggler dialog of `leg`
/// (`leg_id`): the lines the CANCEL this stack sent its INVITE carried, that
/// BYE ending the dialog in the CANCEL's place; where it sent none or it
/// stated none, the deployment's default own cause, whatever ended the call
/// (the straggler's dialog stands in for a CANCEL, which states no cause of
/// its own); none toward a media leg.
fn straggler_release_reason<'a>(
    ctx: &RuleContext<'a>,
    leg: &Leg,
    leg_id: &str,
) -> (Option<&'a str>, Relayed) {
    if is_media(leg) {
        return (None, Relayed::none());
    }
    let cancelled: Vec<SipHeader> = ctx
        .call
        .cancel_reason_sent(leg_id)
        .into_iter()
        .map(|(name, value)| SipHeader { name: name.into(), value: value.into() })
        .collect();
    if cancelled.is_empty() {
        (own_release_reason(ctx, None), Relayed::none())
    } else {
        (None, Relayed::headers(cancelled))
    }
}

/// The copy of the 2xx of the straggler `tag` already released on `leg_id`,
/// whose INVITE's exchange is `released`: its ACK re-passed as it left
/// (§13.2.2.4) while the copy is owed it, nothing past it
/// ([`super::ack_leg::re_ack_copy`]).
fn re_ack_released(fx: &mut HandlerEffects, released: &InviteExchange, tag: &str, leg_id: &str) {
    let label = format!("ACK (fork straggler {tag}, 2xx retransmit) → {leg_id}");
    super::ack_leg::re_ack_copy(fx, released, label, leg_id);
}
