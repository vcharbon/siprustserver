//! Dialog establishment and tracking: b-leg early dialogs (per callee To-tag,
//! forking-aware, minted from the leg's INVITE), the caller-facing dialog
//! fronting each callee dialog, and the a-leg UAS dialogs with their
//! B2BUA-minted tags. A 2xx's confirmation is [`super::confirm`]. Relay itself does NOT live here — see
//! [`super::relay_response`] / [`super::relay_request`].

use call::helpers::{callee_dialog, caller_dialog, caller_dialog_mut, fronting_dialog};
use call::{Call, Dialog, DialogState, EndingBy, LegState, PeerDialog};
use sip_message::draft::HeaderList;
use sip_message::header::{HeaderValue, RecordRouteEntry};
use sip_message::{ContactSet, SipParseError};

use crate::rules::relay;
use b2bua_sdk::model::RuleContext;

use super::ActionExecutor;

impl ActionExecutor<'_> {
    /// Register the current event's b-leg early dialog when the machine handles
    /// a provisional WITHOUT relaying it (a suppressed fork's reliable 1xx):
    /// `track_b_early_dialog` otherwise only runs on the relay path, so a
    /// suppressed fork would have no `(leg, b_tag)` dialog and its AS-originated
    /// PRACK / SDP cache — keyed strictly on that pair — would silently miss.
    /// Only the event's own response can seed the dialog (Contact /
    /// Record-Route / CSeq come from it); other `(leg, tag)` targets must
    /// already be tracked. Idempotent (`track_b_early_dialog` skips a known
    /// tag).
    pub(super) fn ensure_b_early_dialog(
        &mut self,
        call: &mut Call,
        ctx: &RuleContext,
        leg_id: &str,
        b_tag: &str,
    ) {
        if b_tag.is_empty() {
            return;
        }
        let Some(resp) = ctx.response() else { return };
        if ctx.source_leg_id != leg_id || resp.to().tag() != Some(b_tag) {
            return;
        }
        self.track_b_early_dialog(call, leg_id, resp, b_tag);
    }

    /// Mint the early dialog a tagged response to a b-leg's INVITE creates
    /// (RFC 3261 §12.1.2) from the leg's INVITE: its tag, its CSeq as the
    /// start of the dialog's sequence, its client transaction (§13.2.2.4,
    /// RFC 3262 §7.2). Idempotent per tag; a leg this stack did not dial has
    /// none.
    pub(super) fn track_b_early_dialog(
        &mut self,
        call: &mut Call,
        source_leg_id: &str,
        resp: &sip_message::SipResponse,
        to_tag: &str,
    ) {
        let Some(leg) = call.b_legs.iter().find(|l| l.leg_id == source_leg_id) else { return };
        let Some(invite) = leg.outbound_invite().cloned() else { return };
        let cseq = leg.dialled_cseq().unwrap_or_default();
        let sent_invite = leg.dialled_on_dialog();
        if callee_dialog(leg, to_tag).is_some() {
            return;
        }
        let contact = contact_uri(resp.contacts())
            .or_else(|| leg.invite_request_uri.clone())
            .unwrap_or_default();
        // §12.1.2: an EARLY dialog's route set is established from the reliable
        // 1xx's Record-Route, exactly like the 2xx path below — one entry per
        // recorded route (a comma-combined double-record-route is two), reversed
        // (UAC side). Without this a PRACK/UPDATE on the early dialog rides the
        // preloaded bootstrap Route only and under-reproduces the route set (the
        // §12.2.1.1 audit catches it behind a front proxy).
        let route_set = self.dialog_route_set(uac_route_set(resp), call, source_leg_id);
        // An early dialog opened behind this stack's CANCEL of the INVITE is
        // ending from the start (RFC 3261 §9.1).
        let state = if leg.cancel_sent() {
            DialogState::Ending(EndingBy::Cancel)
        } else {
            DialogState::Early
        };
        call::helpers::update_leg(call, source_leg_id, |leg| {
            let mut d = Dialog::new(invite.our_tag, to_tag, state, cseq);
            d.sent_invite = sent_invite;
            d.remote_target = contact;
            d.route_set = route_set;
            leg.dialogs.insert(d);
        });
    }

    /// The a-facing tag of the callee dialog `(b_leg_id, b_tag)`: the one of
    /// the caller-facing dialog fronting it, else one minted and fronting it
    /// now. While the caller's INVITE is in setup a transparent relay mirrors
    /// the callee's early dialogs (every one past the first gets its own tag,
    /// RFC 3262 §3/§4); a masking policy, a confirmed a-leg, or an `answering`
    /// response (a 2xx toward her) mints only for a second dialog of the same
    /// leg and gives a fresh leg the primary, unless the primary carries
    /// another author's session ([`primary_is_anothers`]) or, for an answer, a
    /// masking policy's bare 180 rang there ([`rang_masked`]).
    pub(super) fn a_face_tag(
        &mut self,
        call: &mut Call,
        b_leg_id: &str,
        b_tag: &str,
        answering: bool,
    ) -> String {
        if let Some(d) = fronting_dialog(call, b_leg_id, b_tag) {
            return d.our_tag.clone();
        }
        let primary = self.ensure_a_dialog(call);
        let mirrors_callee_dialogs = call::helpers::relay_first_18x_strategy(call).is_none();
        let in_setup = !answering && call.a_leg.state() != LegState::Confirmed;
        let already_published = {
            let mut fronts =
                call.a_leg.dialogs.iter().filter(|d| !d.is_retired()).flat_map(|d| d.fronts.iter());
            if mirrors_callee_dialogs && in_setup {
                fronts.next().is_some()
            } else {
                fronts.any(|f| f.leg_id == b_leg_id)
            }
        };
        let own = already_published
            || primary_is_anothers(call, &primary, b_leg_id)
            || (answering && rang_masked(call));
        let a_face =
            if own { crate::caller_tags::fronting(call, b_leg_id, b_tag) } else { primary };
        self.map_a_face(call, &a_face, b_leg_id, b_tag);
        a_face
    }

    /// The tag a 2xx of `b_leg_id`, a leg the record lacks, was relayed to the
    /// caller under, as [`Self::a_face_tag`] chose it for an answer from a
    /// leg nothing fronts yet: the fronting tag where the primary carries
    /// another author's session ([`primary_is_anothers`]) or a masking policy's
    /// bare 180 rang there ([`rang_masked`]), else the primary. Its early
    /// dialog is opened under it.
    pub(super) fn unknown_leg_face_tag(
        &mut self,
        call: &mut Call,
        b_leg_id: &str,
        b_tag: &str,
    ) -> String {
        let primary = self.ensure_a_dialog(call);
        if !primary_is_anothers(call, &primary, b_leg_id) && !rang_masked(call) {
            return primary;
        }
        let a_face = crate::caller_tags::fronting(call, b_leg_id, b_tag);
        open_early_a_dialog(call, &a_face);
        a_face
    }

    /// The tag a masking policy shows the callee dialog `(b_leg_id, b_tag)`
    /// under: the one its earlier bare 180 pinned (`pinned`), else the
    /// primary, else, where the primary carries another author's session
    /// ([`primary_is_anothers`]), one of its own.
    pub(super) fn masked_face_tag(
        &mut self,
        call: &mut Call,
        pinned: Option<String>,
        b_leg_id: &str,
        b_tag: &str,
    ) -> String {
        if let Some(pinned) = pinned {
            if caller_dialog(call, &pinned).is_some() {
                return pinned;
            }
            return self.ensure_a_dialog_with(call, Some(pinned));
        }
        let primary = self.ensure_a_dialog(call);
        if primary_is_anothers(call, &primary, b_leg_id) {
            crate::caller_tags::fronting(call, b_leg_id, b_tag)
        } else {
            primary
        }
    }

    /// The caller-facing tag an early-media provisional whose body `author`
    /// wrote is shown under. `stated` → the service states the caller's early
    /// identity: it seeds the a-dialog, re-stamps one a b-leg confirm minted
    /// before any caller-facing response carried it, and beside a tag the
    /// caller was already shown opens an early dialog of its own (RFC 3261
    /// §12.1.2), as does `sdp`, the description it brings, beside a callee's
    /// other one she was sent under that tag ([`stated_face`]). Absent →
    /// [`Self::media_face_tag`]. Either way a media leg's early media holds its
    /// dialog alone (RFC 3264 §8).
    pub(super) fn early_media_tag(
        &mut self,
        call: &mut Call,
        stated: Option<&str>,
        author: relay::Author<'_>,
        sdp: Option<&[u8]>,
    ) -> String {
        let media = match author {
            relay::Author::Leg(leg) if leg != call.a_leg.leg_id => Some(leg),
            _ => None,
        };
        let Some(t) = stated else {
            return match media {
                Some(media) => self.media_face_tag(call, media),
                None => self.ensure_a_dialog(call),
            };
        };
        let t = &stated_face(call, t, author, sdp);
        let primary = self.ensure_a_dialog_with(call, Some(t.to_string()));
        let held = caller_dialog(call, t).is_some();
        if !held && call::helpers::a_tag_shown(call, &primary) {
            open_early_a_dialog(call, t);
        } else if !held {
            // The a-leg's own dialog was never shown: the caller knows it
            // under no tag, so it takes the stated one.
            if let Some(d) = own_a_dialog_mut(call) {
                d.our_tag = t.to_string();
            }
            call.a_leg.own_tag = Some(t.to_string());
        }
        if let Some(media) = media {
            show_media(call, t, media);
        }
        t.to_string()
    }

    /// The caller-facing tag the early media of the media leg `media_leg` is
    /// shown under when the service states none: the dialog already showing
    /// it; else the a-leg's own dialog where the caller was shown nothing
    /// under it and it fronts no callee, so a non-2xx final still answers
    /// under a tag she holds (RFC 3261 §17.2.1); else an early dialog of its
    /// own beside the tags she holds. Either way that dialog shows the media
    /// leg alone ([`Dialog::shows_media`]): a callee's provisionals and its 2xx go out under
    /// another tag ([`Self::a_face_tag`]), and the 2xx ends the media leg's
    /// early dialog (RFC 3261 §12.1.2, RFC 3264 §8).
    pub(super) fn media_face_tag(&mut self, call: &mut Call, media_leg: &str) -> String {
        let showing = call
            .a_leg
            .dialogs
            .iter()
            .find(|d| d.is_live() && d.shows_media.as_deref() == Some(media_leg));
        if let Some(d) = showing {
            return d.our_tag.clone();
        }
        let primary = self.ensure_a_dialog(call);
        let free = caller_dialog(call, &primary)
            .is_some_and(|d| !d.shown && d.fronts.is_empty() && d.shows_media.is_none());
        let tag = if free { primary } else { crate::caller_tags::of_leg(call, media_leg) };
        open_early_a_dialog(call, &tag);
        show_media(call, &tag, media_leg);
        tag
    }

    /// Ensure the a-leg has a dialog of its own with a stable B2BUA-minted tag
    /// ([`call::Leg::own_tag`]); return that tag (the To-tag presented to alice
    /// on every a-facing response no callee dialog names).
    pub(super) fn ensure_a_dialog(&mut self, call: &mut Call) -> String {
        self.ensure_a_dialog_with(call, None)
    }

    /// Like [`Self::ensure_a_dialog`] but, when the a-dialog is being created,
    /// uses `preferred` as its tag instead of minting a fresh one (tag
    /// continuity across forking/failover, `relayFirst18xTo180`). A caller
    /// whose INVITE took a non-2xx final holds no dialog of it (RFC 3261
    /// §12.1): none is opened then, and the tag returned names none; nor is one
    /// for a stored INVITE naming no remote target, a defect
    /// ([`crate::turn_notes::STORED_IMAGE_READS`]).
    pub(super) fn ensure_a_dialog_with(
        &mut self,
        call: &mut Call,
        preferred: Option<String>,
    ) -> String {
        if let Some(own) = call.a_leg.own_tag.clone() {
            if caller_dialog(call, &own).is_some() {
                return own;
            }
        }
        if call.a_leg.invite_final_sent().is_some_and(|status| !(200..300).contains(&status)) {
            return call.a_leg.own_tag.clone().or(preferred).unwrap_or_default();
        }
        let tag = preferred.unwrap_or_else(|| crate::caller_tags::own(call));
        let Some(a_invite) = self.caller_invite(call) else { return tag };
        let a_leg_id = call.a_leg.leg_id.clone();
        // Ingress refuses an INVITE with no readable Contact (RFC 3261
        // §8.1.1.8): a stored one without is a defect, and opens no dialog.
        let Some(remote_target) = contact_uri(a_invite.contacts()) else {
            let detail = "the caller's stored INVITE names no remote target".to_string();
            self.turn.notes.defect(crate::turn_notes::STORED_IMAGE_READS, detail, call);
            return tag;
        };
        // §12.1.1: the a-leg is a UAS dialog — route set is the INVITE's
        // Record-Route entries in forward order, one entry per recorded route (a
        // comma-combined header — the proxy's double-record-route halves — is
        // two), same as the b-leg path above.
        let route_set = self.dialog_route_set(uas_route_set(&a_invite), call, &a_leg_id);
        let invite_cseq = i64::from(a_invite.cseq().seq());
        let mut dialog = caller_facing_dialog(&tag, &call.a_leg_invite.from_tag, invite_cseq);
        dialog.remote_target = remote_target;
        dialog.route_set = route_set;
        call.a_leg.dialogs.insert(dialog);
        call.a_leg.own_tag = Some(tag.clone());
        tag
    }

    /// Show the callee dialog `(b_leg_id, b_tag)` to the caller under `a_tag`:
    /// the caller-facing dialog of that tag fronts it, opened beside the
    /// a-leg's own dialog when the a-leg does not hold it yet
    /// ([`open_early_a_dialog`]), or as the a-leg's own dialog when it holds
    /// none. Nothing is shown once the caller's INVITE has its final, nor for
    /// a callee dialog already fronted.
    pub(super) fn map_a_face(&mut self, call: &mut Call, a_tag: &str, b_leg_id: &str, b_tag: &str) {
        if call.a_leg.invite_final_sent().is_some()
            || a_tag.is_empty()
            || fronting_dialog(call, b_leg_id, b_tag).is_some()
        {
            return;
        }
        if call.a_leg.own_tag.is_none() {
            self.ensure_a_dialog_with(call, Some(a_tag.to_string()));
        }
        open_early_a_dialog(call, a_tag);
        if let Some(d) = caller_dialog_mut(call, a_tag) {
            d.fronts.push(PeerDialog { leg_id: b_leg_id.to_string(), peer_tag: b_tag.to_string() });
        }
    }

    /// The route set to store on a dialog, given a read of the peer's recorded
    /// routes. A recorded route no reader accepts must NOT become an empty
    /// route set: an empty set sends every in-dialog request straight at the
    /// peer's Contact — pod-direct — while the deployment requires every
    /// worker-originated request to traverse the front proxy (a peer's pod IP
    /// is not routable peer-to-peer, so the call is lost the moment it moves).
    /// Such a read falls back to the configured outbound proxy as the dialog's
    /// one route and names the call on stderr; with no proxy configured
    /// (local/dev, where the transport IS peer-direct) the set stays empty.
    pub(super) fn dialog_route_set(
        &mut self,
        read: Result<Vec<String>, SipParseError>,
        call: &Call,
        leg_id: &str,
    ) -> Vec<String> {
        match read {
            Ok(set) => set,
            Err(err) => {
                let call_ref = &call.call_ref;
                let over = self.config.home_carrier(relay::leg_home(call, leg_id));
                let fallback = relay::outbound_proxy_route_set(self.config, over);
                let route = fallback.first().map(String::as_str).unwrap_or("<none configured>");
                tracing::warn!(
                    %call_ref,
                    %leg_id,
                    error = %err,
                    %route,
                    "a recorded route does not read; the dialog route set falls back to the \
                     outbound proxy — an empty route set would send in-dialog requests pod-direct"
                );
                fallback
            }
        }
    }
}

/// Whether the caller's dialog `primary` carries a session `b_leg_id`'s peer
/// is not the author of: a media leg's early media, or a description a
/// provisional already brought her there. She ignores a second description in
/// that dialog (RFC 3261 §13.2.1), so `b_leg_id`'s session goes in a dialog of
/// its own (§12.1.2, RFC 3264 §8).
fn primary_is_anothers(call: &Call, primary: &str, b_leg_id: &str) -> bool {
    caller_dialog(call, primary).is_some_and(|d| {
        d.shows_media.is_some() || relay::described_by_another(call, &d.id(), b_leg_id)
    })
}

/// Whether a masking policy's bare 180 rang the caller: it fronts the callee
/// dialogs it was sent for alone, and the answer of any other opens a dialog
/// of its own (RFC 3261 §12.1.2).
fn rang_masked(call: &Call) -> bool {
    call::helpers::relay_first_18x_strategy(call).is_some()
        && call::helpers::relay_first_18x_first_relayed(call)
}

/// The tag a description `sdp` of the leg `author` names goes to the caller
/// under, where the service states `stated`: that one, unless a callee's
/// provisional brought her another description under it, which she keeps (RFC
/// 3261 §13.2.1); then the leg's own ([`crate::caller_tags::of_leg`]). A dialog
/// showing a media leg is the service's to state again.
pub(super) fn stated_face(
    call: &Call,
    stated: &str,
    author: relay::Author<'_>,
    sdp: Option<&[u8]>,
) -> String {
    let held = caller_dialog(call, stated).filter(|d| d.shows_media.is_none()).map(Dialog::id);
    match (author, held, sdp) {
        (relay::Author::Leg(leg), Some(held), Some(sdp))
            if relay::holds_anothers_other(call, &held, leg, sdp) =>
        {
            crate::caller_tags::of_leg(call, leg)
        }
        _ => stated.to_string(),
    }
}

/// Record that the caller-facing dialog `tag` shows the early media of the
/// media leg `media_leg` ([`Dialog::shows_media`]), so no callee is shown
/// under it ([`ActionExecutor::a_face_tag`]). Nothing for a leg that is not a
/// media leg. Request routing on the dialog is untouched.
fn show_media(call: &mut Call, tag: &str, media_leg: &str) {
    let media = call
        .b_legs
        .iter()
        .any(|l| l.leg_id == media_leg && call::helpers::leg_kind(l) == call::LegKind::Media);
    if let Some(d) = caller_dialog_mut(call, tag).filter(|_| media) {
        d.shows_media = Some(media_leg.to_string());
    }
}

/// The a-leg's own dialog ([`call::Leg::own_tag`]), to update.
pub(super) fn own_a_dialog_mut(call: &mut Call) -> Option<&mut Dialog> {
    let own = call.a_leg.own_tag.clone()?;
    caller_dialog_mut(call, &own)
}

/// A caller-facing early dialog under our tag `tag` toward the caller's tag
/// `caller_tag`: the remote sequence number is the caller's INVITE CSeq
/// (RFC 3261 §12.1.1), and ours is empty, so our first request toward the
/// caller carries 1 (§12.2.1.1, §8.1.1.5).
fn caller_facing_dialog(tag: &str, caller_tag: &str, invite_cseq: i64) -> Dialog {
    let mut dialog = Dialog::new(tag, caller_tag, DialogState::Early, 0);
    dialog.peer_cseq = Some(invite_cseq);
    dialog
}

/// Open the caller-facing early dialog `tag` names beside the a-leg's own
/// dialog: a record of its own — same caller and route set, its target the
/// caller's INVITE Contact ([`caller_invite_target`]) — with fresh sequences
/// ([`caller_facing_dialog`], RFC 3261 §12.1.2). Nothing is opened for an
/// empty tag, a tag the a-leg already holds, an a-leg with no dialog of its
/// own yet, or a stored INVITE naming no Contact.
pub(super) fn open_early_a_dialog(call: &mut Call, tag: &str) {
    if tag.is_empty() || caller_dialog(call, tag).is_some() {
        return;
    }
    if let Some(face) = sibling_caller_dialog(call, tag) {
        call.a_leg.dialogs.insert(face);
    }
}

/// A caller-facing early dialog under our tag `tag` beside the a-leg's own
/// dialog: its caller and route set, the caller's INVITE Contact as its
/// target, fresh sequences. `None` with no own dialog or no Contact to read.
fn sibling_caller_dialog(call: &Call, tag: &str) -> Option<Dialog> {
    let own = call.a_leg.own_tag.as_deref().and_then(|t| caller_dialog(call, t))?;
    let target = caller_invite_target(call)?;
    let mut face = caller_facing_dialog(tag, &own.peer_tag, i64::from(call.a_leg_invite.cseq));
    face.route_set = own.route_set.clone();
    face.remote_target = target;
    Some(face)
}

/// The remote target a caller-facing dialog starts at: the URI of the
/// caller's INVITE Contact (RFC 3261 §12.1.1), whatever refresh moved a
/// sibling dialog's target (§12.2.2). `None` where the stored INVITE does not
/// rebuild or names no Contact.
fn caller_invite_target(call: &Call) -> Option<String> {
    let invite = relay::rebuild_a_leg_invite(&call.a_leg_invite).ok()?;
    contact_uri(invite.contacts())
}

/// Confirm the caller's answered dialog, the one whose tag is `tag`: the
/// caller-facing dialog of that tag, or one opened now for a tag never shown
/// ([`sibling_caller_dialog`]), nothing where none opens. It becomes the
/// a-leg's own dialog. Every other
/// caller-facing dialog the answer supersedes — early, or confirmed under an
/// answer the caller was never sent — retires with the relays still open in
/// it, so a
/// request the caller sends on an early dialog the answer abandoned matches no
/// live dialog and draws `481` (RFC 3261 §12.2.2), a PRACK of a provisional
/// shown there excepted (RFC 3262 §3), while the finals of those
/// relays still reach her (§8.1.3.3). The answered dialog's session state
/// becomes the leg's.
pub(super) fn adopt_a_tag(call: &mut Call, tag: &str) {
    if caller_dialog(call, tag).is_none() {
        let Some(d) = sibling_caller_dialog(call, tag) else { return };
        call.a_leg.dialogs.insert(d);
    }
    for d in call.a_leg.dialogs.iter_mut() {
        if d.our_tag == tag {
            d.state = DialogState::Confirmed;
        } else if matches!(d.state, DialogState::Early | DialogState::Confirmed) {
            d.state = DialogState::Retired;
        }
    }
    call.a_leg.own_tag = Some(tag.to_string());
    // The answered dialog's session is the leg's from now on (RFC 3264 §8).
    let caller_tag = call.a_leg_invite.from_tag.clone();
    relay::adopt_answered_caller_dialog(&mut call.a_leg, tag, &caller_tag);
}

/// The dialog's remote target: the URI of the peer's Contact (RFC 3261
/// §12.1.1/§12.1.2), as the parse read it; `None` when the peer sent none.
pub(super) fn contact_uri(contacts: &ContactSet) -> Option<String> {
    contacts.as_slice().first().map(|c| c.uri().to_string())
}

/// The route set a UAC applies: the responder's recorded routes reversed
/// (RFC 3261 §12.1.2). One entry per recorded route, so a comma-combined line —
/// the front proxy's double record-route — yields both halves in wire order.
/// Errs when a recorded route does not read or is no request's target; the
/// caller decides, and an empty route set is never that decision (see
/// `ActionExecutor::dialog_route_set`).
pub(super) fn uac_route_set(resp: &sip_message::SipResponse) -> Result<Vec<String>, SipParseError> {
    Ok(route_texts(resp.record_route_set()?.reversed()))
}

/// The route set a UAS applies: the requester's recorded routes in the order
/// they were recorded (RFC 3261 §12.1.1). Fallible for the same reason as
/// [`uac_route_set`].
fn uas_route_set(req: &sip_message::SipRequest) -> Result<Vec<String>, SipParseError> {
    Ok(route_texts(req.record_route_set()?))
}

/// Recorded routes as the text the `call` crate stores (it has no sip-message
/// dependency, ADR-0008).
fn route_texts(entries: HeaderList<RecordRouteEntry>) -> Vec<String> {
    entries.iter().map(HeaderValue::to_wire).collect()
}

#[cfg(test)]
#[path = "dialog_track_tests.rs"]
mod tests;
