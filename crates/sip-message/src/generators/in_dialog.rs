//! In-dialog request generation (RFC 3261 §12.2.1.1): BYE, re-INVITE, PRACK,
//! NOTIFY, INFO, UPDATE, MESSAGE, REFER — plus the loose/strict Request-URI +
//! Route-set computation shared with the ACK generator.

use super::capabilities::CapabilitySet;
use super::emit;
use super::error::GenerateError;
use super::methods::InDialogMethod;
use super::spec::StackDialog;
use crate::draft::RequestDraft;
use crate::header::{
    self, CSeq, CallId, Event, HeaderName, HeaderValue, MaxForwards, MediaType, RAck, RouteEntry,
    SubscriptionState, Uri, Via,
};
use crate::method::Method;
use crate::sip_str::SipStr;
use crate::types::{SipHeader, SipRequest};

/// Compute the Request-URI and ordered Route header values for an in-dialog
/// request, given the dialog's remote target and route set (RFC 3261
/// §12.2.1.1 / §16.12):
///   - empty route set → `(remote_target, [])`;
///   - loose (the first route's URI carries `;lr`) → `(remote_target,
///     route_set)` as-is;
///   - strict → `(first route URI, rest of route_set ++ <remote_target>)`.
///
/// The remote target goes without the escaped headers its Contact may carry
/// (RFC 3261 §19.1.1). A first route no reader accepts is carried through
/// untouched, so an unreadable entry never redirects the request at itself.
pub(super) fn route_for_in_dialog(remote_target: Uri, route_set: &[String]) -> (Uri, Vec<String>) {
    let remote_target = remote_target.without_escaped_headers();
    let Some(first) = route_set.first() else {
        return (remote_target, Vec::new());
    };
    match RouteEntry::parse(&SipStr::owned(first)) {
        Ok(entry) if !entry.uri().is_loose_route() => {
            let request_uri = entry.uri().clone();
            let mut routes: Vec<String> = route_set.iter().skip(1).cloned().collect();
            routes.push(format!("<{}>", remote_target.text()));
            (request_uri, routes)
        }
        _ => (remote_target, route_set.to_vec()),
    }
}

/// The Request-URI an in-dialog request carries on a dialog whose remote
/// target is the text `remote_target` and whose route set is `route_set` (RFC
/// 3261 §12.2.1.1): the remote target, without the escaped headers its Contact
/// may carry, or the first route's URI where that route is strict.
pub fn in_dialog_request_uri(remote_target: &str, route_set: &[String]) -> Uri {
    route_for_in_dialog(emit::uri(remote_target), route_set).0
}

/// Put a route set on the request, one Route line per entry, in order. The
/// dialog stores its route set as text (it learned it from the wire), so each
/// line rides verbatim.
pub(super) fn with_routes(mut draft: RequestDraft, routes: &[String]) -> RequestDraft {
    for route in routes {
        draft = draft.push_raw(HeaderName::Route, SipStr::owned(route));
    }
    draft
}

/// The dialog's identity headers (RFC 3261 §12.2.1.1): local identity plus
/// local tag in From, remote identity plus remote tag in To, then the Call-ID.
/// A dialog restored mid-confirm on another node can carry an
/// EMPTY remote tag; the To then goes out tag-less rather than malformed, and
/// the degenerate dialog is handled elsewhere.
pub(super) fn with_dialog_identity(draft: RequestDraft, dialog: &StackDialog) -> RequestDraft {
    draft
        .push_raw(
            HeaderName::From,
            emit::name_addr_text(&dialog.local_uri, Some(&dialog.local_tag)),
        )
        .push_raw(
            HeaderName::To,
            emit::name_addr_text(&dialog.remote_uri, Some(&dialog.remote_tag)),
        )
        .set(CallId::new(SipStr::owned(&dialog.call_id)))
}

/// Inputs for [`generate_in_dialog_request`]. Every header is a typed value;
/// the dialog contributes From / To / Call-ID / Route.
#[derive(Debug, Clone, Default)]
pub struct GenerateInDialogRequestOpts {
    /// This hop's own Via. Required.
    pub via: Option<Via>,
    /// Contact — required for the target-refresh methods
    /// [`super::contact_policy::request_states_contact`] names; ignored for
    /// every other method (no Contact rides).
    pub contact: Option<header::Contact>,
    pub body: Vec<u8>,
    pub content_type: Option<MediaType>,
    /// Caller-stated header lines, carried verbatim (name spelling included).
    pub extra_headers: Vec<SipHeader>,
    /// Required when method == PRACK (RFC 3262).
    pub rack: Option<RAck>,
    /// Required when method == NOTIFY (RFC 6665 §7.2).
    pub event: Option<Event>,
    /// Required when method == NOTIFY (RFC 6665 §4.1.3).
    pub subscription_state: Option<SubscriptionState>,
    /// Explicit CSeq override; defaults to `dialog.local_cseq + 1`.
    pub cseq: Option<u32>,
    /// The hop count this request states; `None` states the RFC 3261 §8.1.1.6
    /// default. A request minted BECAUSE one arrived states that request's
    /// count instead ([`crate::hops::forwarded_max_forwards`]).
    pub max_forwards: Option<u32>,
    /// Remote-target override; defaults to `dialog.remote_target`. The route
    /// set still decides the Request-URI (§12.2.1.1).
    pub request_uri: Option<Uri>,
    /// The capability set an in-dialog INVITE advertises (RFC 3261
    /// §13.2.1 / §20.5 / §20.37 / §20.1); ignored for every other method.
    /// `None` advertises nothing: a re-INVITE this stack originates states no
    /// set of its own, and one it relays carries the peer's through
    /// `extra_headers`. Precedence, most specific first: an `extra_headers`
    /// line naming a half wins over this set — so a caller relaying a peer's
    /// advertisement through `extra_headers` must drop it first, or the peer's
    /// value wins.
    pub capabilities: Option<CapabilitySet>,
}

/// Result of [`generate_in_dialog_request`]: the request plus the dialog with
/// `local_cseq` bumped to the used CSeq (callers persist the new dialog).
pub struct InDialogResult {
    pub request: SipRequest,
    pub dialog: StackDialog,
}

/// Build an in-dialog request (RFC 3261 §12.2.1.1).
pub fn generate_in_dialog_request(
    method: InDialogMethod,
    dialog: &StackDialog,
    opts: &GenerateInDialogRequestOpts,
) -> Result<InDialogResult, GenerateError> {
    let next_cseq = match opts.cseq {
        Some(cseq) => cseq,
        None => dialog.local_cseq.checked_add(1).ok_or(GenerateError::SequenceExhausted)?,
    };
    let remote_target =
        opts.request_uri.clone().unwrap_or_else(|| emit::uri(&dialog.remote_target));
    let (uri, routes) = route_for_in_dialog(remote_target, &dialog.route_set);
    let hop = opts.via.clone().ok_or(GenerateError::Missing("via"))?;
    let verb = Method::from(method);

    let mut draft = RequestDraft::new(verb.clone(), uri)
        .push(hop)
        .set(MaxForwards::new(opts.max_forwards.unwrap_or(emit::DEFAULT_MAX_FORWARDS)));
    draft = with_dialog_identity(draft, dialog).set(CSeq::new(next_cseq, verb));

    // Contact only where it refreshes the dialog target
    // (`contact_policy::request_states_contact`).
    if super::contact_policy::request_states_contact(&Method::from(method)) {
        draft = draft.push(opts.contact.clone().ok_or(GenerateError::Missing("contact"))?);
    }

    draft = with_routes(draft, &routes);

    if method == InDialogMethod::Prack {
        if let Some(rack) = &opts.rack {
            draft = draft.set(rack.clone());
        }
    }
    if method == InDialogMethod::Notify {
        if let Some(event) = &opts.event {
            draft = draft.set(event.clone());
        }
        if let Some(state) = &opts.subscription_state {
            draft = draft.set(state.clone());
        }
    }
    if method == InDialogMethod::Invite {
        // Advertise the stated capability set, half by half — but never
        // duplicate a header the caller already carries through `extra_headers`
        // (duplicated values merge per RFC 3261 §7.3.1), which is how an
        // explicit line stays the most specific statement.
        if let Some(caps) = &opts.capabilities {
            for entry in caps.entries() {
                if !emit::carries(&opts.extra_headers, entry.name()) {
                    draft = draft.push_entry(entry);
                }
            }
        }
    }

    draft = emit::extra_headers(draft, &opts.extra_headers);
    let request = emit::request(emit::framed(draft, opts.body.clone(), opts.content_type.clone()))?;
    let next_dialog = StackDialog { local_cseq: next_cseq, ..dialog.clone() };
    Ok(InDialogResult { request, dialog: next_dialog })
}
