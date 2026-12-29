//! Event → call resolution: derive the `callRef`, source leg, direction and
//! call incarnation for every event kind (synchronously), including the
//! acting-backup takeover re-key from the replica store's SIP index.

use call::{Call, Direction, IndexHit, IndexLookup, KeyKind};
use sip_message::header::{ParamValue, Via};
use sip_message::{Method, SipMessage, SipRequest};

use super::deferred_parks::DeferredParks;
use super::materialise::{names_server_branch, names_unanswered_caller_invite};
use super::topology_cookie::foreign_primary;
use super::undecided::is_undecided;
use super::unrestored::copies_parked;
use super::RouterCtx;
use crate::store::StoreError;
use b2bua_sdk::event::CallEvent;
use sip_txn::SentFor;

/// How an event resolves to a call + the leg it arrived on.
pub(super) struct Resolution {
    pub(super) call_ref: Option<String>,
    pub(super) source_leg_id: String,
    pub(super) direction: Direction,
    pub(super) initial_invite: bool,
    /// The incarnation of the call the event belongs to: the one a timer, a
    /// timeout or an internal event was stamped with, or the `callRef` with
    /// the `ci` mark our Via (a response) or Contact (an in-dialog request's
    /// Request-URI) carried. `None` when it states none: it belongs to
    /// whichever call is live on the `callRef`.
    pub(super) incarnation: Option<String>,
    /// The namespace of the SIP index key the call was found by, when the
    /// event states no leg of its own: `source_leg_id` is then a placeholder
    /// until [`bind_indexed_leg`](Self::bind_indexed_leg) names the leg that
    /// owns the key.
    pub(super) indexed: Option<KeyKind>,
    /// A copy of the caller's initial INVITE of this node's own call that
    /// awaits its restore ([`InitialInvite::Unrestored`]), judged at its turn
    /// (`super::unrestored`).
    pub(super) unrestored_copy: bool,
}

impl Resolution {
    /// Take the call an index lookup found for an event that states no
    /// `callRef`; an event that states no leg either is bound to the leg
    /// owning the matched key once the call is in hand.
    pub(super) fn found_by_index(&mut self, hit: IndexHit, event: &CallEvent) {
        self.call_ref = Some(hit.call_ref);
        if !states_leg(event) {
            self.indexed = Some(hit.kind);
        }
    }

    /// Take the replicated call an initial INVITE is a copy of
    /// ([`initial_invite_copy`]): the INVITE is that call's, never a new
    /// call's.
    pub(super) fn copy_of(&mut self, hit: IndexHit, event: &CallEvent) {
        self.found_by_index(hit, event);
        self.initial_invite = false;
    }

    /// Bind the source leg of an event whose call the SIP index found to the
    /// leg of `call` that owns the matched key ([`IndexLookup::owning_leg`]).
    /// A resolution the event stated a leg for, or whose owning leg `call`
    /// does not hold, is left as it is.
    pub(super) fn bind_indexed_leg(&mut self, call: &Call, event: &CallEvent) {
        let Some(kind) = self.indexed else { return };
        let Some(lookup) = event_lookup(event) else { return };
        if let Some(leg) = lookup.owning_leg(kind, call) {
            self.source_leg_id = leg.to_string();
            self.direction = leg_direction(leg);
        }
    }
}

/// Resolve the `callRef`, source leg and incarnation for an event
/// (synchronous, no blocking). A response of an authenticated peer that answered a
/// client transaction is of the call and the leg its request was sent for, `sent_for`,
/// whatever its Via marks: the peer that answers writes that Via, and knows no other
/// call by its branch.
pub(super) fn resolve(
    ctx: &RouterCtx,
    event: &CallEvent,
    sent_for: Option<&SentFor>,
) -> Resolution {
    if let Some(sent_for) = sent_for {
        return resolve_answer(sent_for);
    }
    let mut res = resolve_call(ctx, event);
    res.incarnation = incarnation(event, res.call_ref.as_deref());
    res
}

/// The call and the leg a request of this node was sent for; of no call where it
/// marked none.
fn resolve_answer(sent_for: &SentFor) -> Resolution {
    let source_leg_id = sent_for.leg_id.clone().unwrap_or_else(|| "a".into());
    let stated = sent_for.call_ref.as_deref().zip(sent_for.incarnation_mark.as_deref());
    Resolution {
        direction: leg_direction(&source_leg_id),
        call_ref: sent_for.call_ref.clone(),
        source_leg_id,
        initial_invite: false,
        incarnation: stated.map(|(call_ref, mark)| call::derive_incarnation(call_ref, mark)),
        indexed: None,
        unrestored_copy: false,
    }
}

/// Whether the response `event` carries marks another call or leg on its Via than
/// the one its request was `sent_for`. One that dropped the marks tells nothing.
pub(super) fn marks_another_call(event: &CallEvent, sent_for: &SentFor) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Response(resp) = message.as_ref() else { return false };
    let read = |name: &str| {
        let mark = resp.top_via().param(name).and_then(ParamValue::as_str);
        mark.map(crate::stack_identity::decode_param)
    };
    let differs = |marked: Option<String>, own: &Option<String>| {
        marked.is_some_and(|marked| own.as_ref() != Some(&marked))
    };
    differs(read("cr"), &sent_for.call_ref) || differs(read("lg"), &sent_for.leg_id)
}

/// The incarnation `event` states for the call `call_ref` names
/// ([`Resolution::incarnation`]).
fn incarnation(event: &CallEvent, call_ref: Option<&str>) -> Option<String> {
    let CallEvent::Sip { message, .. } = event else {
        return event.incarnation().map(str::to_string);
    };
    // Read beside our own `callRef` / `cr` only: a Request-URI that is not
    // our Contact states no incarnation of ours.
    let mark = match message.as_ref() {
        SipMessage::Request(req) => {
            let uri = req.request_uri();
            uri.param("callRef").and(uri.param("ci"))
        }
        SipMessage::Response(resp) => resp.top_via().param("cr").and(resp.top_via().param("ci")),
    };
    let mark = mark.and_then(ParamValue::as_str).map(crate::stack_identity::decode_param)?;
    Some(call::derive_incarnation(call_ref?, &mark))
}

/// The `callRef` of the call an INVITE of `call_id` and `from_tag` opens here: of the
/// authenticated `peer` that sent it, if any, and apart from another's under the same
/// two.
fn call_ref_of(ctx: &RouterCtx, (call_id, from_tag): (&str, &str), peer: Option<&str>) -> String {
    let node = &ctx.config.self_ordinal;
    match peer {
        None => call::derive_call_ref(node, call_id, from_tag),
        Some(peer) => {
            let mark = ctx.stateless_tagger.for_caller(peer, call_id, from_tag);
            call::derive_call_ref_of(node, call_id, from_tag, &mark)
        }
    }
}

fn resolve_call(ctx: &RouterCtx, event: &CallEvent) -> Resolution {
    match event {
        CallEvent::Sip { message, peer, .. } => match message.as_ref() {
            SipMessage::Request(req) => {
                if req.method() == Method::Invite && req.to().tag().is_none() {
                    let from_tag = req.from().tag().unwrap_or("");
                    let call_ref =
                        call_ref_of(ctx, (req.call_id().as_str(), from_tag), peer.as_deref());
                    return Resolution {
                        call_ref: Some(call_ref),
                        source_leg_id: "a".into(),
                        direction: Direction::FromA,
                        initial_invite: true,
                        incarnation: None,
                        indexed: None,
                        unrestored_copy: false,
                    };
                }
                // In-dialog request: read our cr/lg from the Request-URI params.
                // URI parameter names are case-insensitive (RFC 3261 §19.1.1), so
                // the stamped `callRef` answers to any spelling. A request that
                // states no `callRef` is found through the SIP index, the
                // in-memory one here and the replicated one on an acting
                // backup (`replica_takeover`). A CANCEL the transaction layer
                // passes up names an incoming INVITE (see `Cancelled` below).
                let mut res = Resolution {
                    direction: Direction::FromA,
                    call_ref: None,
                    source_leg_id: "a".into(),
                    initial_invite: false,
                    incarnation: None,
                    indexed: None,
                    unrestored_copy: false,
                };
                if let Some(leg) = request_leg(req) {
                    res.direction = leg_direction(&leg);
                    res.source_leg_id = leg;
                }
                match stated_call_ref(req) {
                    Some(call_ref) => res.call_ref = Some(call_ref),
                    None => {
                        if let Some(hit) =
                            ctx.state.resolve_from_peer(request_lookup(req), peer.as_deref())
                        {
                            res.found_by_index(hit, event);
                        }
                    }
                }
                res
            }
            SipMessage::Response(resp) => {
                // Response: read our cr/lg from the top Via we stamped.
                let ids = via_cr_lg(resp.top_via()).unwrap_or(ViaIds { cr: None, lg: "a".into() });
                let mut res = Resolution {
                    direction: leg_direction(&ids.lg),
                    call_ref: ids.cr,
                    source_leg_id: ids.lg,
                    initial_invite: false,
                    incarnation: None,
                    indexed: None,
                    unrestored_copy: false,
                };
                if res.call_ref.is_none() {
                    if let Some(hit) =
                        ctx.state.resolve_from_peer(response_lookup(resp), peer.as_deref())
                    {
                        res.found_by_index(hit, event);
                    }
                }
                res
            }
        },
        CallEvent::Cancelled { call_id, from_tag, peer, .. } => {
            // The index names the call when it holds the cancelled INVITE's
            // identity (see `IndexLookup::Cancel` for which keys qualify). On a
            // miss the callRef is derived as the INVITE derived it, so a CANCEL
            // that overtakes its INVITE's `create()` still queues behind that
            // INVITE on the same call; one with no INVITE reaches no live call
            // and takes the orphan path in `process`.
            let call_ref = ctx
                .state
                .resolve_from_peer(IndexLookup::Cancel { call_id, from_tag }, peer.as_deref())
                .map(|hit| hit.call_ref)
                .unwrap_or_else(|| call_ref_of(ctx, (call_id, from_tag), peer.as_deref()));
            Resolution {
                call_ref: Some(call_ref),
                source_leg_id: "a".into(),
                direction: Direction::FromA,
                initial_invite: false,
                incarnation: None,
                indexed: None,
                unrestored_copy: false,
            }
        }
        CallEvent::Timeout { call_ref, leg_id, .. } => {
            let leg = leg_id.clone().unwrap_or_else(|| "a".into());
            Resolution {
                direction: leg_direction(&leg),
                call_ref: call_ref.clone(),
                source_leg_id: leg,
                initial_invite: false,
                incarnation: None,
                indexed: None,
                unrestored_copy: false,
            }
        }
        CallEvent::Timer { call_ref, key, .. } => {
            let leg = key.leg_id().unwrap_or("a").to_string();
            Resolution {
                direction: leg_direction(&leg),
                call_ref: Some(call_ref.clone()),
                source_leg_id: leg,
                initial_invite: false,
                incarnation: None,
                indexed: None,
                unrestored_copy: false,
            }
        }
        CallEvent::InternalEvent { call_ref, .. } => Resolution {
            call_ref: Some(call_ref.clone()),
            source_leg_id: "a".into(),
            direction: Direction::FromA,
            initial_invite: false,
            incarnation: None,
            indexed: None,
            unrestored_copy: false,
        },
        // A lifecycle event is delivered, never dispatched: it names no call.
        CallEvent::Lifecycle(_) => Resolution {
            call_ref: None,
            source_leg_id: "a".into(),
            direction: Direction::FromA,
            initial_invite: false,
            incarnation: None,
            indexed: None,
            unrestored_copy: false,
        },
    }
}

/// Recover the takeover call of an in-dialog SIP request from the replica
/// store's SIP index (the acting-backup production path). The requests that
/// name a dialog ([`names_a_dialog`]) are candidates; an initial request, a
/// response, or a non-SIP event is never a dialog takeover. `Ok(None)` when not
/// applicable or no replica matches — the caller then treats the event as
/// unroutable; `Err` when the replica read failed.
pub(super) async fn replica_takeover(
    ctx: &RouterCtx,
    event: &CallEvent,
) -> Result<Option<IndexHit>, StoreError> {
    let CallEvent::Sip { message, peer, .. } = event else { return Ok(None) };
    let SipMessage::Request(req) = message.as_ref() else { return Ok(None) };
    if !names_a_dialog(req) {
        return Ok(None);
    }
    ctx.state.resolve_from_replica_index(request_lookup(req), peer.as_deref()).await
}

/// Whether `req` names a dialog of a call: it carries a To-tag, or it is a
/// CANCEL, which names its INVITE's Call-ID and From-tag (RFC 3261 §9.1), the
/// same key, for a ringing call.
pub(super) fn names_a_dialog(req: &SipRequest) -> bool {
    req.to().tag().is_some() || req.method() == Method::Cancel
}

/// The `callRef` of this node's own call an initial INVITE names, as a copy
/// of that call's INVITE names it; `None` for any other event.
pub(super) fn initial_invite_named(ctx: &RouterCtx, event: &CallEvent) -> Option<String> {
    let res = resolve_call(ctx, event);
    res.call_ref.filter(|_| res.initial_invite)
}

/// What an initial INVITE is to this node ([`initial_invite_copy`]).
pub(super) enum InitialInvite {
    /// A call of this node's own, new or a copy of one here.
    Own,
    /// A copy of the replicated call the hit names: taken over, it is absorbed
    /// by the transaction the record rebuilds for it. `unanswered`: it copies
    /// the caller's unanswered initial INVITE, whose transaction the record
    /// rebuilds whole, so the layer's transaction for the copy gives way to it.
    CopyOf { hit: IndexHit, unanswered: bool },
    /// The INVITE of `primary`, another worker, that copies no transaction of
    /// a record this node holds: placing it would dial a second call. It is
    /// dropped while that worker lives, and answered the bare 503 once it
    /// reads dead here ([`super::foreign_copy`]).
    Foreign { primary: String },
    /// A copy of the initial INVITE of this node's own call that awaits its
    /// restore: parked ([`copies_parked`]), or its park deferred by a bulk
    /// reclaim, until its deferred arming ran ([`DeferredParks::copies`]). It
    /// queues on that call's queue, unjudged, keeping its transaction, and is
    /// judged at its turn.
    Unrestored,
}

/// **A copy of a replicated call's initial INVITE.** An INVITE with no To-tag,
/// with nothing here under its own `callRef`, reaching a node that
/// replicates, is a copy (RFC 3261 §17.2.3) of the replicated call whose
/// incoming leg it names when it carries that call's INVITE CSeq and its
/// top-Via branch names that call's own server transaction
/// ([`names_server_branch`]), answered or not — the caller retransmitting to
/// the backup of a dead primary, through the cookie or through a fresh
/// selection — whatever worker the cookie names: the node holding the record
/// of a decided call serves it. Failing that, an INVITE whose cookie names
/// another primary is that primary's (the proxy re-placed its
/// retransmission): foreign. Any other is this node's own, as is every
/// INVITE of a node that does not replicate: it backs up no primary. Before
/// the replicated calls, one copying the INVITE of a parked call, or of a call
/// of `parks`, the parks a bulk reclaim deferred, is that call's.
pub(super) async fn initial_invite_copy(
    ctx: &RouterCtx,
    event: &CallEvent,
    res: &Resolution,
    parks: Option<&DeferredParks>,
) -> InitialInvite {
    let (true, Some(derived)) = (res.initial_invite, res.call_ref.as_deref()) else {
        return InitialInvite::Own;
    };
    let CallEvent::Sip { message, peer, .. } = event else { return InitialInvite::Own };
    let SipMessage::Request(req) = message.as_ref() else { return InitialInvite::Own };
    let peer = peer.as_deref();
    let cseq = req.cseq().seq();
    if !ctx.state.replicates() || ctx.unborn.holds(derived, cseq) {
        return InitialInvite::Own;
    }
    if parks.is_some_and(|parks| parks.copies(req, peer)) || copies_parked(ctx, derived, req) {
        return InitialInvite::Unrestored;
    }
    if ctx.state.contains(derived) {
        return InitialInvite::Own;
    }
    if let Some((hit, unanswered)) = replicated_call_copied(ctx, req, peer).await {
        ctx.state.note_takeover_resolved(&hit);
        return InitialInvite::CopyOf { hit, unanswered };
    }
    match foreign_primary(req, &ctx.config.self_ordinal) {
        Some(primary) => InitialInvite::Foreign { primary },
        None => InitialInvite::Own,
    }
}

/// The replicated call `req`, of the authenticated `peer` if any, is a copy of the initial INVITE
/// of: its incoming leg is `req`'s, its INVITE CSeq `req`'s, and `req`'s top-Via branch names its
/// own server transaction; with whether that transaction is the caller's unanswered initial INVITE.
/// An undecided call is no copy's: its decision may still be in flight at a live primary; the
/// proxy's dead verdict, the departure or a reclaim takes it over and asks its decision again
/// (ADR-0047 D4).
async fn replicated_call_copied(
    ctx: &RouterCtx,
    req: &sip_message::SipRequest,
    peer: Option<&str>,
) -> Option<(IndexHit, bool)> {
    let call_id = req.call_id().as_str();
    let from_tag = req.from().tag().unwrap_or("");
    let lookup = IndexLookup::Invite { call_id, from_tag };
    let hit = ctx.state.replica_index_hit(lookup, peer).await.ok()??;
    let (copy, _) = ctx.state.peek_replica(&hit.call_ref).await.ok()?;
    let call = copy.call;
    let branch = req.top_via().branch().unwrap_or_default();
    let copied = call.a_leg_invite.cseq == req.cseq().seq() && names_server_branch(&call, branch);
    (copied && !is_undecided(&call)).then(|| (hit, names_unanswered_caller_invite(&call, branch)))
}

/// The `callRef` our Contact stamped on a request's Request-URI.
fn stated_call_ref(req: &sip_message::SipRequest) -> Option<String> {
    req.request_uri()
        .param("callRef")
        .and_then(ParamValue::as_str)
        .map(crate::stack_identity::decode_param)
}

/// Whether the router attributes the server transaction of `req` to the call it resolves `req` to:
/// `req` states no `callRef` (an element rewrote its Request-URI, so the call is found by dialog
/// identity), or an authenticated peer or one of a trust zone sent it, whose word on it is judged
/// first (`is_of_a_peer`); and it opens a transaction the transaction layer attributes by the
/// Request-URI when nobody is authenticated and it states one. An ACK opens none and a CANCEL's
/// transaction is attributed to no call. An out-of-dialog INVITE's is not attributed here: one that
/// opens a call is attributed to none, and one that copies a call's INVITE is relinquished or takes
/// the attribution of the seed whose final it takes.
pub(super) fn attributed_on_resolution(req: &sip_message::SipRequest, is_of_a_peer: bool) -> bool {
    let method = req.method();
    let opens_call = method == Method::Invite && req.to().tag().is_none();
    !opens_call
        && method != Method::Ack
        && method != Method::Cancel
        && (is_of_a_peer || stated_call_ref(req).is_none())
}

/// The index lookup for a request that carries no `callRef` of ours: a CANCEL
/// names the incoming INVITE it cancels, any other request its sender's
/// dialog tag.
fn request_lookup(req: &sip_message::SipRequest) -> IndexLookup<'_> {
    let call_id = req.call_id().as_str();
    let from_tag = req.from().tag().unwrap_or("");
    if req.method() == Method::Cancel {
        IndexLookup::Cancel { call_id, from_tag }
    } else {
        IndexLookup::Peer { call_id, tag: from_tag }
    }
}

/// The index lookup for a response that carries no `callRef` of ours: the
/// tag its sender chose.
fn response_lookup(resp: &sip_message::SipResponse) -> IndexLookup<'_> {
    IndexLookup::Peer { call_id: resp.call_id().as_str(), tag: resp.to().tag().unwrap_or("") }
}

/// The index lookup a SIP event resolves by when it states no `callRef`.
fn event_lookup(event: &CallEvent) -> Option<IndexLookup<'_>> {
    let CallEvent::Sip { message, .. } = event else { return None };
    Some(match message.as_ref() {
        SipMessage::Request(req) => request_lookup(req),
        SipMessage::Response(resp) => response_lookup(resp),
    })
}

/// The leg our Contact stamped on a request's Request-URI.
fn request_leg(req: &sip_message::SipRequest) -> Option<String> {
    req.request_uri()
        .param("leg")
        .and_then(ParamValue::as_str)
        .map(crate::stack_identity::decode_param)
}

/// Whether a SIP event names the leg it arrived on: the Request-URI `leg`
/// our Contact stamped, or the `lg` our Via stamped.
fn states_leg(event: &CallEvent) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    match message.as_ref() {
        SipMessage::Request(req) => request_leg(req).is_some(),
        SipMessage::Response(resp) => resp.top_via().param("lg").is_some(),
    }
}

fn leg_direction(leg: &str) -> Direction {
    if leg == "a" {
        Direction::FromA
    } else {
        Direction::FromB
    }
}

/// The `;cr=`/`;lg=` identity params stamped on a Via we emitted.
struct ViaIds {
    cr: Option<String>,
    lg: String,
}

/// Extract the [`ViaIds`] from a Via header value's `;cr=`/`;lg=` params.
fn via_cr_lg(via: &Via) -> Option<ViaIds> {
    let cr = via.param("cr").and_then(ParamValue::as_str);
    let lg = via.param("lg").and_then(ParamValue::as_str);
    if cr.is_none() && lg.is_none() {
        return None;
    }
    Some(ViaIds {
        cr: cr.map(crate::stack_identity::decode_param),
        lg: lg.map(crate::stack_identity::decode_param).unwrap_or_else(|| "a".into()),
    })
}
