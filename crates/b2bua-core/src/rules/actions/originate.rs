//! Requests the B2BUA originates itself in a leg's dialog: the re-INVITE,
//! NOTIFY and the generic in-dialog request (`SendRequestToLeg`);
//! the PRACKs it owes are [`super::prack`]'s. The new leg's INVITE is [`super::create_leg`]'s;
//! relaying an *inbound* request is [`super::relay_request`]'s.

use call::helpers::bump_our_cseq;
use call::TxnKind;
use call::{Call, DialogId};
use sip_message::generators::{self, GenerateInDialogRequestOpts, InDialogMethod};
use sip_message::header::{Event, HeaderValue, SubscriptionState};
use sip_message::{Method, SipStr};

use crate::effects::{
    HandlerEffects, OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance,
};
use crate::rules::capabilities;
use crate::rules::relay;

use super::request_to_leg_method::sent_to_a_leg;
use super::select::{in_dialog_method, leg_at};
use super::teardown::Relayed;
use super::ActionExecutor;

/// What a re-INVITE this stack originates offers.
#[derive(Clone, Copy)]
pub(super) enum Offered<'a> {
    /// A description by its author, which continues the dialog's session.
    By(relay::Author<'a>),
    /// The one the peer holds ([`relay::offered_again`]).
    Held,
}

impl ActionExecutor<'_> {
    /// Compose and send the NOTIFY on `leg_id`'s dialog `id`, the dialog's next
    /// CSeq, carrying `event`'s subscription state (RFC 6665 §8.1.2) and
    /// `body`: what this stack asks for there next waits for its final. The
    /// subscription's gate and order are [`super::subscription`]'s.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn notify_now(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        id: &DialogId,
        event: &str,
        subscription_state: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) {
        let Some(leg) = leg_at(call, leg_id) else { return };
        let Some(dialog) = leg.dialogs.by_tags(&id.our_tag, &id.peer_tag).cloned() else {
            return;
        };
        let outbound_cseq = dialog.next_cseq();
        let gen_dialog = relay::to_gen_dialog(leg, &dialog);
        let branch = self.turn.ids.new_branch();
        let opts = GenerateInDialogRequestOpts {
            via: Some(relay::leg_via_on(
                (self.config, relay::leg_home(call, leg_id)),
                self.marks(call),
                leg_id,
                Some(relay::RequestFacts {
                    method: "NOTIFY",
                    uri: &gen_dialog.remote_target,
                    route: "",
                    offer: false,
                }),
                branch,
            )),
            contact: relay::leg_contact(call, leg_id),
            body: body.to_vec(),
            content_type: content_type.and_then(relay::media_type),
            cseq: Some(relay::wire_cseq(outbound_cseq)),
            // A value the reader rejects still reaches the peer as the policy
            // stated it — this stack does not invent an event package.
            event: Some(
                Event::parse(&SipStr::owned(event))
                    .unwrap_or_else(|_| Event::new(SipStr::owned(event))),
            ),
            subscription_state: Some(
                SubscriptionState::parse(&SipStr::owned(subscription_state))
                    .unwrap_or_else(|_| SubscriptionState::new(SipStr::owned(subscription_state))),
            ),
            ..Default::default()
        };
        // The dialog's number advances only for a NOTIFY that is built.
        let res = match generators::generate_in_dialog_request(
            InDialogMethod::Notify,
            &gen_dialog,
            &opts,
        ) {
            Ok(res) => res,
            Err(e) => return relay::unbuilt(&call.call_ref, leg_id, "NOTIFY", &e),
        };
        bump_our_cseq(call, leg_id, id);
        let dest = relay::target_dest(&gen_dialog.remote_target);
        let (out_req, dest) = relay::apply_b_leg_egress(
            self.config,
            leg_id,
            &gen_dialog.route_set,
            res.request,
            dest,
        );
        let notify = OutboundSipEffect {
            body: OutboundBody::Request(out_req),
            mode: OutboundTxnMode::NewClient(TxnKind::NonInvite),
            destination: dest,
            label: format!("NOTIFY → {leg_id}"),
            leg_id: Some(leg_id.to_string()),
            provenance: Provenance::Authored,
            from_leg: None,
        };
        self.record_own_effect(call, leg_id, id, &notify);
        fx.outbound.push(notify);
        self.notify_left(call, leg_id, id, event, outbound_cseq);
    }

    /// Originate a re-INVITE on `leg_id` carrying `body` as the new offer, typed
    /// `content_type` (`None`: SDP) and described by `descriptors`, plus
    /// `add_headers` (Allow/Supported), the leg's capability set
    /// ([`capabilities::for_reinvite`]) filling what they leave unstated.
    /// CSeq = the dialog's `our_cseq` + 1. Nothing leaves while an INVITE
    /// transaction is in progress on the dialog ([`Self::invite_may_leave`]).
    /// The response comes back classified by the leg the B2BUA's stamped Via
    /// names (cr/lg) and is claimed by the asking rule's service; a refusal
    /// for now is sent again up to `retries` times first
    /// ([`super::reinvite_retry`]).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_reinvite(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        body: &[u8],
        content_type: Option<&str>,
        descriptors: &[sip_message::SipHeader],
        add_headers: &[sip_message::draft::Entry],
        author: relay::Author<'_>,
        retries: u8,
    ) {
        let stated: Vec<sip_message::SipHeader> = add_headers
            .iter()
            .map(|e| sip_message::SipHeader {
                name: sip_message::SipStr::owned(e.name().as_wire_str()),
                value: e.text(),
            })
            .collect();
        self.reinvite_stating(
            call,
            fx,
            leg_id,
            body,
            content_type,
            descriptors,
            stated,
            Offered::By(author),
            retries,
        );
    }

    /// [`Self::send_reinvite`] carrying the lines `stated`: the one path an
    /// INVITE this stack originates on a dialog takes, so each becomes the
    /// dialog's INVITE record (RFC 3261 §13.2.2.4), holding the `retries` its
    /// refusals for now still draw, and is guarded (§14.1). One with retries,
    /// asked while this stack's refusal of the peer's INVITE there awaits its
    /// ACK (§14.1 rule 2), waits unsent as a retry does
    /// ([`Self::defer_reinvite`]).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn reinvite_stating(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        body: &[u8],
        content_type: Option<&str>,
        descriptors: &[sip_message::SipHeader],
        stated: Vec<sip_message::SipHeader>,
        offered: Offered<'_>,
        retries: u8,
    ) {
        let Some(leg) = leg_at(call, leg_id) else { return };
        let Some(dialog) = call::helpers::carrying_dialog(leg).cloned() else { return };
        let t_id = dialog.id();
        if !self.invite_may_leave(call, leg_id, &t_id, "re-INVITE") {
            return;
        }
        // The INVITE that created this leg's dialog: the originator's own on
        // hers, the one the stack sent on a leg it dialled.
        let creating = if leg_id == call.a_leg.leg_id {
            self.caller_invite(call)
        } else {
            let notes = &mut self.turn.notes;
            let dialled = leg.dialled_sent();
            dialled.and_then(|sent| {
                crate::stored_image::request_noted(&sent.image, call, "re-INVITE", notes)
            })
        };
        let outbound_cseq = dialog.next_cseq();
        let deferred =
            retries > 0 && call::helpers::refusal_unacknowledged(call, leg_id, &t_id).is_some();
        // The call as it stands before the re-INVITE records anything: one
        // that is not built leaves it so.
        let unsent = call.clone();
        if !deferred {
            bump_our_cseq(call, leg_id, &t_id);
        }

        let branch = self.turn.ids.new_branch();
        let Some(leg) = leg_at(call, leg_id) else {
            *call = unsent;
            self.leg_gone(call, leg_id, "re-INVITE");
            return;
        };
        let gen_dialog = relay::to_gen_dialog(leg, &dialog);
        let mut extra = relay::authored_lines("re-INVITE to a leg", stated, fx);
        // RFC 7315 §5.6: the arm's vector for the leg, unless the action states one.
        let vector = sip_message::header::ChargingVector::header_name();
        if !extra.iter().any(|h| vector.matches(&h.name)) {
            if let Some(line) = crate::rules::charging::in_dialog_invite_vector(call, leg_id) {
                extra.push(sip_message::SipHeader {
                    name: sip_message::SipStr::owned(vector.as_wire_str()),
                    value: sip_message::SipStr::owned(&line),
                });
            }
        }
        relay::describe_body(&mut extra, body, descriptors);
        let content_type = (!body.is_empty())
            .then(|| content_type.and_then(relay::media_type).unwrap_or_else(relay::sdp));
        let description = relay::description_in(body, content_type.as_ref(), &extra);
        let capabilities =
            capabilities::for_reinvite(call, leg_id, creating.as_ref(), description.is_some());
        let leaving = relay::Leaving { body: body.to_vec(), content_type, headers: extra };
        let relay::Leaving { body, content_type, headers: extra } = match offered {
            Offered::Held => {
                let policy = self.config.sdp_form.as_ref();
                let body = relay::offered_again(call, leg_id, &t_id, leaving.body, policy);
                relay::Leaving { body, ..leaving }
            }
            Offered::By(author) => relay::continue_on_leg(
                call,
                leg_id,
                Some(&dialog.id()),
                author,
                relay::Rides::Request { method: &Method::Invite, answers: None, from: None },
                leaving,
                self.config.sdp_form.as_ref(),
            ),
        };
        let opts = GenerateInDialogRequestOpts {
            via: Some(relay::leg_via_on(
                (self.config, relay::leg_home(call, leg_id)),
                self.marks(call),
                leg_id,
                Some(relay::RequestFacts {
                    method: "INVITE",
                    uri: &gen_dialog.remote_target,
                    route: &relay::route_past_front(self.config, &gen_dialog.route_set),
                    offer: description.is_some(),
                }),
                branch.clone(),
            )),
            contact: relay::leg_contact(call, leg_id),
            body,
            content_type,
            cseq: Some(relay::wire_cseq(outbound_cseq)),
            extra_headers: extra,
            capabilities: Some(capabilities),
            ..Default::default()
        };
        let res = match generators::generate_in_dialog_request(
            InDialogMethod::Invite,
            &gen_dialog,
            &opts,
        ) {
            Ok(res) => res,
            Err(e) => {
                *call = unsent;
                return relay::unbuilt(&call.call_ref, leg_id, "re-INVITE", &e);
            }
        };
        let dest = relay::target_dest(&gen_dialog.remote_target);
        let (out_req, dest) = relay::apply_b_leg_egress(
            self.config,
            leg_id,
            &gen_dialog.route_set,
            res.request,
            dest,
        );

        // The re-INVITE becomes the dialog's INVITE record, so the ACK-for-2xx
        // echoes its CSeq (§13.2.2.4). The ACK branch, its retained datagram
        // and any armed ACK obligation belonged to the prior INVITE — this new
        // transaction's 2xx mints/arms its own.
        let record = call::RequestRecord {
            origin: call::RequestOrigin::Own,
            sent: Some(super::request_record::sent_request(&out_req, &dest)),
            deadline_ms: Some(self.config.invite_bound_ends_at(self.now_ms)),
            offered: relay::carries_sdp(&out_req),
            relayed_by: self.owners.this.clone(),
            author: self.turn.rule.map(str::to_string),
            invite: Some(call::InviteExchange { retries_left: retries, ..Default::default() }),
            ..call::RequestRecord::relayed("INVITE", i64::from(out_req.cseq().seq()), 0)
        };
        if deferred {
            self.defer_reinvite(call, fx, leg_id, &t_id, record);
            return;
        }
        call::helpers::open_sent_invite(call, leg_id, &t_id, record);

        fx.outbound.push(OutboundSipEffect {
            body: OutboundBody::Request(out_req),
            mode: OutboundTxnMode::NewClient(TxnKind::Invite),
            destination: dest,
            label: format!("re-INVITE → {leg_id}"),
            leg_id: Some(leg_id.to_string()),
            provenance: Provenance::Authored,
            from_leg: None,
        });
    }

    /// Originate an in-dialog request on `leg_id`'s confirmed dialog
    /// ([`b2bua_sdk::model::RuleAction::SendRequestToLeg`]): keepalive
    /// OPTIONS, opaque-body INFO (MSCML), deferred-relay re-emission. A BYE
    /// takes the method table's BYE row ([`Self::send_bye`]); an INVITE is the
    /// re-INVITE [`Self::send_reinvite`] sends, recorded and guarded alike. A
    /// method [`sent_to_a_leg`] does not name is not sent
    /// ([`Self::method_not_sent`]).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_request_to_leg(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        method: &str,
        body: &[u8],
        content_type: Option<&str>,
        headers: &[(String, String)],
        descriptors: &[sip_message::SipHeader],
        author: relay::Author<'_>,
    ) {
        let Some(m) = in_dialog_method(&Method::from_wire(method)).filter(sent_to_a_leg) else {
            return self.method_not_sent(call, leg_id, method);
        };
        if m == InDialogMethod::Bye {
            let content_type = content_type
                .and_then(relay::media_type)
                .or_else(|| (!body.is_empty()).then(relay::sdp));
            let lines = stated_lines(method, headers, body, descriptors, fx);
            let relayed = Relayed { headers: lines, body: body.to_vec(), content_type, from: None };
            return self.send_bye(call, fx, leg_id, None, relayed, None);
        }
        let Some(leg) = leg_at(call, leg_id) else { return };
        // Probe the dialog the leg's requests ride ([`call::helpers::carrying_dialog`]).
        // Skip when the leg holds none (nothing to probe).
        let dialog = match call::helpers::carrying_dialog(leg) {
            Some(d) => d.clone(),
            None => {
                // An early/mid-confirm leg legitimately has no confirmed dialog
                // yet — skip quietly. A CONFIRMED leg with none is a broken
                // invariant that silently drops every in-dialog request to
                // this leg — never swallow it.
                if leg.state() == call::LegState::Confirmed {
                    tracing::error!(
                        call_ref = %call.call_ref,
                        %leg_id,
                        dialogs = leg.dialogs.len(),
                        %method,
                        "INVARIANT VIOLATION: leg is Confirmed but holds no confirmed dialog — \
                         cannot originate the in-dialog request, so keepalive will never fire \
                         and this leg is permanently un-probeable"
                    );
                }
                return;
            }
        };
        if m == InDialogMethod::Invite {
            let stated = application_lines(headers);
            return self.reinvite_stating(
                call,
                fx,
                leg_id,
                body,
                content_type,
                descriptors,
                stated,
                Offered::By(author),
                0,
            );
        }
        // Advance + persist the dialog CSeq by exactly one (§12.2.1.1), exactly as
        // every other in-dialog originator here. Without this the in-dialog
        // keepalive OPTIONS re-derives the same CSeq every cycle and the later
        // relayed BYE collides on it — an RFC 3261 violation a real UAS rejects.
        let t_id = dialog.id();
        // `KeepaliveCseqReuse` (the wire-fault seam) emits the keepalive at the
        // CSeq the dialog already used and leaves the dialog un-advanced: the
        // exact defect `cseq-in-dialog-order` gates on, on purpose.
        let reuse = m == InDialogMethod::Options
            && self.turn.faults.is_armed(crate::wire_fault_set::WireFaultPoint::KeepaliveCseqReuse);
        let outbound_cseq = if reuse { dialog.our_cseq } else { dialog.next_cseq() };
        // The call as it stands before the request records anything: one that
        // is not built leaves it so.
        let unsent = call.clone();
        if !reuse {
            bump_our_cseq(call, leg_id, &t_id);
        }

        // Opaque body carrier (MSCML INFO rides here): default the content type
        // to `application/sdp` when a body is present and none was given.
        let content_type = content_type
            .and_then(relay::media_type)
            .or_else(|| (!body.is_empty()).then(relay::sdp));
        let extra_headers = stated_lines(method, headers, body, descriptors, fx);
        let branch = self.turn.ids.new_branch();
        let Some(leg) = leg_at(call, leg_id) else {
            *call = unsent;
            self.leg_gone(call, leg_id, method);
            return;
        };
        let gen_dialog = relay::to_gen_dialog(leg, &dialog);
        let leaving = relay::Leaving { body: body.to_vec(), content_type, headers: extra_headers };
        let relay::Leaving { body, content_type, headers: extra_headers } = relay::continue_on_leg(
            call,
            leg_id,
            Some(&dialog.id()),
            author,
            relay::Rides::Request { method: &Method::from_wire(method), answers: None, from: None },
            leaving,
            self.config.sdp_form.as_ref(),
        );
        let opts = GenerateInDialogRequestOpts {
            via: Some(relay::leg_via_on(
                (self.config, relay::leg_home(call, leg_id)),
                self.marks(call),
                leg_id,
                Some(relay::RequestFacts {
                    method,
                    uri: &gen_dialog.remote_target,
                    route: "",
                    offer: false,
                }),
                branch,
            )),
            contact: relay::leg_contact(call, leg_id),
            cseq: Some(relay::wire_cseq(outbound_cseq)),
            body,
            content_type,
            extra_headers,
            ..Default::default()
        };
        let res = match generators::generate_in_dialog_request(m, &gen_dialog, &opts) {
            Ok(res) => res,
            Err(e) => {
                *call = unsent;
                return relay::unbuilt(&call.call_ref, leg_id, method, &e);
            }
        };
        let dest = relay::target_dest(&gen_dialog.remote_target);
        let (out_req, dest) = relay::apply_b_leg_egress(
            self.config,
            leg_id,
            &gen_dialog.route_set,
            res.request,
            dest,
        );
        let request = OutboundSipEffect {
            body: OutboundBody::Request(out_req),
            mode: OutboundTxnMode::NewClient(TxnKind::NonInvite),
            destination: dest,
            label: format!("{method} → {leg_id}"),
            leg_id: Some(leg_id.to_string()),
            provenance: own_provenance(method),
            from_leg: None,
        };
        self.record_own_effect(call, leg_id, &t_id, &request);
        fx.outbound.push(request);
    }

    /// The answer to `offer` rejecting every stream (RFC 3264 §6, port 0) —
    /// the least a dialog about to end, or a party that gave no answer, can
    /// commit to, stating the address of the home `home` names.
    pub(super) fn rejecting_answer(&mut self, home: Option<&str>, offer: &[u8]) -> Option<Vec<u8>> {
        sip_message::sdp_answer::reject_offer(
            offer,
            &sip_message::BuildHeldSdpOptions {
                local_ip: self.config.home_address(home).0.to_string(),
                now_ms: self.now_ms,
            },
        )
    }
}

/// The provenance of this stack's own in-dialog request of `method`: an
/// OPTIONS leaves as a probe, any other as authored.
pub(super) fn own_provenance(method: &str) -> Provenance {
    if method == "OPTIONS" {
        Provenance::Probe
    } else {
        Provenance::Authored
    }
}

/// The lines a service states on its `method` request carrying `body`: its
/// application headers verbatim (a held `User-To-User` re-emitted toward the
/// peer on a deferred relay) and the descriptors of the body. Body-owned
/// headers are left to `body` and its content type. A line the wire cannot
/// carry whole, or of a name the stack writes itself, is left out
/// ([`relay::authored_lines`]): the request still leaves.
fn stated_lines(
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
    descriptors: &[sip_message::SipHeader],
    fx: &mut HandlerEffects,
) -> Vec<sip_message::SipHeader> {
    let mut lines = application_lines(headers);
    relay::describe_body(&mut lines, body, descriptors);
    relay::authored_lines(&format!("{method} to a leg"), lines, fx)
}

/// A service's application `headers` as lines, the body-owned
/// Content-Type and Content-Length left to the body.
fn application_lines(headers: &[(String, String)]) -> Vec<sip_message::SipHeader> {
    headers
        .iter()
        .filter(|(n, _)| {
            let named = sip_message::HeaderName::from(n.as_str());
            named != sip_message::HeaderName::ContentType
                && named != sip_message::HeaderName::ContentLength
        })
        .map(|(name, value)| sip_message::SipHeader {
            name: name.clone().into(),
            value: value.clone().into(),
        })
        .collect()
}
