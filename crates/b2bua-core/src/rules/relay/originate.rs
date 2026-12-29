//! [`build_b_leg_on`] — the single mint point for every leg the B2BUA originates:
//! the callee b-leg, and the REFER transfer leg (fed the caller's rehydrated
//! INVITE via [`super::rebuild_a_leg_invite`]). The originated leg's tags, CSeq
//! space and Contact are minted fresh; its Call-ID derives from the
//! originator's ([`super::call_id`]).

use call::{Leg, RemoteInfo, TxnKind};
use sip_ids::TurnIds;
use sip_message::generators::{
    self, CapabilitySet, GenerateOutOfDialogRequestOpts, OutOfDialogMethod, RelayScope, SourceBody,
};
use sip_message::header::{
    self, ChargingVector, HeaderClass, HeaderName, HeaderValue, Minted, NameAddr,
};
use sip_message::write_check::{self, WriteRefusal};
use sip_message::{hops, SipHeader as MsgHeader, SipRequest, SipStr};

use crate::config::B2buaConfig;
use crate::effects::{OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance};

use super::address::{address, UnreadableAddress};
use super::body::{description_in, media_type, override_content_type};
use super::dialled_head::{head_bound, held_to_first_ingress};
use super::egress::apply_b_leg_egress;
use super::identity::{allocate_leg_contact_on, dialling_via_on, stated_contact, CallMarks};
use super::identity_line::{dialled_from_line, dialled_identity, dialled_to_line, stated_identity};
use super::option_tags::{apply_offered_option_tags, apply_withheld_option_tags};
use super::stated_text::{admitted, writable_on_new_request};
use b2bua_sdk::model::Body;

/// What an override's bytes are to the originator's body, the one place an
/// override is classed: the originator's own bytes are [`SourceBody::Verbatim`];
/// a body of the originator's media type standing in its place, typed as
/// [`override_content_type`] types it, is [`SourceBody::Replaced`]; none at
/// all, a body of another type, or one described by the message it was taken
/// from ([`Body::descriptors`]) is [`SourceBody::Dropped`] — nothing of the
/// originator's describes it.
fn override_role(a_leg_invite: &SipRequest, body: &Body) -> SourceBody {
    let source = a_leg_invite.body();
    if body.bytes.is_empty() || !body.descriptors.is_empty() || source.is_empty() {
        return SourceBody::Dropped;
    }
    if body.bytes.as_slice() == source.as_ref() {
        return SourceBody::Verbatim;
    }
    let source_type = a_leg_invite.raw(HeaderName::ContentType).next().and_then(media_type);
    let override_type = override_content_type(a_leg_invite, body);
    match (source_type, override_type.as_deref().and_then(media_type)) {
        (Some(source), Some(stated)) if source.is(stated.token()) => SourceBody::Replaced,
        _ => SourceBody::Dropped,
    }
}

/// The transparency scope of the INVITE this B2BUA originates: the set
/// describing the originator's body rides as far as the minted body still
/// answers for it ([`override_role`]). An override composed around attached
/// parts states its own framing ([`minted_body`]), so none of it rides as a
/// relayed line.
fn relay_scope(a_leg_invite: &SipRequest, body_override: Option<&Body>) -> RelayScope<'static> {
    let scope = RelayScope::request();
    match body_override {
        None => scope,
        Some(body) if body.parts.is_some() => scope.without_source_body(),
        Some(body) => match override_role(a_leg_invite, body) {
            SourceBody::Verbatim => scope,
            SourceBody::Replaced => scope.with_replaced_body(),
            SourceBody::Dropped => scope.without_source_body(),
        },
    }
}

/// Whether a relayed header may ride beside the minted body: an entity header
/// the relay scope does not class ([`generators::describes_body`]) describes
/// the originator's body only where that body rides whole.
fn describes_minted_body(scope: RelayScope<'_>, name: &str) -> bool {
    scope.body == SourceBody::Verbatim
        || generators::describes_body(name)
        || !sip_message::is_entity_header(name)
}

/// The lines describing an override's bytes: those of the message it was
/// taken from ([`Body::descriptors`]), else the originator's as far as
/// [`override_role`] keeps them describing it — all of its entity headers
/// beside its own bytes, the role alone beside a stand-in.
pub(super) fn override_descriptors(
    a_leg_invite: &SipRequest,
    body: &Body,
) -> Vec<(String, String)> {
    let pairs = |lines: &[MsgHeader]| -> Vec<(String, String)> {
        lines.iter().map(|h| (h.name.to_string(), h.value.to_string())).collect()
    };
    if !body.descriptors.is_empty() {
        return pairs(&body.descriptors);
    }
    match override_role(a_leg_invite, body) {
        SourceBody::Verbatim => pairs(a_leg_invite.headers()),
        SourceBody::Replaced => {
            let scope = RelayScope::request().with_replaced_body();
            let described: Vec<MsgHeader> = generators::body_descriptors(a_leg_invite.headers())
                .into_iter()
                .filter(|h| generators::relayable(&h.name, scope))
                .collect();
            pairs(&described)
        }
        SourceBody::Dropped => Vec::new(),
    }
}

/// The body the minted INVITE carries, its media type, and the entity headers
/// the INVITE states for it: the source's body, an override's bytes with the
/// lines describing them ([`override_descriptors`]), or an override's session
/// description beside its attached parts, headed by those lines. A part line
/// the wire cannot carry whole, or that is no entity header of a part lifted
/// to be the body ([`sip_message::attach_parts`]), is left out and pushed onto
/// `skipped`.
fn minted_body(
    a_leg_invite: &SipRequest,
    body_override: Option<&Body>,
    skipped: &mut Vec<WriteRefusal>,
) -> (Vec<u8>, Option<header::MediaType>, Vec<(String, String)>) {
    if let Some((body, parts)) = body_override.and_then(|b| Some((b, b.parts.as_ref()?))) {
        let ct = override_content_type(a_leg_invite, body);
        let described = override_descriptors(a_leg_invite, body);
        let attached = sip_message::attach_parts(ct.as_deref(), &described, &body.bytes, parts);
        skipped.extend(attached.refused);
        let content_type = attached.content_type.as_deref().and_then(media_type);
        return (attached.body, content_type, attached.headers);
    }
    let (body, described) = match body_override {
        Some(b) if !b.descriptors.is_empty() && !b.bytes.is_empty() => {
            (b.bytes.clone(), override_descriptors(a_leg_invite, b))
        }
        Some(b) => (b.bytes.clone(), Vec::new()),
        None => (a_leg_invite.body().to_vec(), Vec::new()),
    };
    let content_type = if body.is_empty() {
        None
    } else {
        match body_override {
            Some(b) => override_content_type(a_leg_invite, b),
            None => a_leg_invite.raw(HeaderName::ContentType).next().map(str::to_string),
        }
        .as_deref()
        .and_then(media_type)
    };
    (body, content_type, described)
}

/// True iff `header_updates` names `header` with no value — a caller stating
/// that this name does not ride, which the §16.6 relay and the configured
/// carry-through both honour so a withheld name has one meaning on every path.
fn removed(header_updates: &[(String, Option<String>)], header: &HeaderName) -> bool {
    header_updates.iter().any(|(name, value)| value.is_none() && header.matches(name))
}

/// The lines `header_updates` set on the leg the stack dials: a name the mint
/// does not take from a decision ([`admitted`]) and every line of a
/// single-valued header set on more than one line are left out, as though
/// never stated, their refusals pushed onto `skipped` (ADR-0053 §7).
pub(crate) fn decided_sets(
    header_updates: &[(String, Option<String>)],
    skipped: &mut Vec<WriteRefusal>,
) -> Vec<MsgHeader> {
    let set: Vec<MsgHeader> = admitted(header_updates, Minted::Request, skipped)
        .into_iter()
        .filter_map(|(n, v)| v.map(|val| MsgHeader { name: n.into(), value: val.into() }))
        .collect();
    write_check::one_line_each(set, skipped)
}

/// The INVITE that dialled `leg`, as it left the stack (after every edit a
/// route applied), re-parsed from the leg's dialling INVITE record. `None` on
/// the originator's leg, which the stack did not dial.
pub(crate) fn dialling_invite(leg: &Leg) -> Option<SipRequest> {
    super::ack::parse_request(&leg.dialled_sent()?.image)
}

/// [`build_b_leg_on`] for a leg on the first home.
#[cfg(any(test, feature = "testkit"))]
#[allow(clippy::too_many_arguments)]
pub fn build_b_leg(
    marks: CallMarks,
    leg_id: &str,
    a_leg_invite: &SipRequest,
    dest: (String, u16),
    new_ruri: Option<&str>,
    new_from: Option<&str>,
    new_to: Option<&str>,
    config: &B2buaConfig,
    ids: &mut TurnIds,
    body_override: Option<&Body>,
    header_updates: &[(String, Option<String>)],
    capabilities: &CapabilitySet,
    charging: Option<&call::features::ChargingVectorFeature>,
    withheld_option_tags: &[String],
    offered_option_tags: &[String],
    kind: Option<call::LegKind>,
    caller_invite_pending: bool,
    now_ms: i64,
    skipped: &mut Vec<WriteRefusal>,
) -> Result<(Leg, OutboundSipEffect), UnreadableAddress> {
    build_b_leg_on(
        marks,
        leg_id,
        a_leg_invite,
        dest,
        new_ruri,
        new_from,
        new_to,
        (config, None),
        ids,
        body_override,
        header_updates,
        capabilities,
        charging,
        withheld_option_tags,
        offered_option_tags,
        kind,
        caller_invite_pending,
        now_ms,
        skipped,
    )
}

/// Build a fresh b-leg + its outbound INVITE effect (initial route + failover).
///
/// Errs when a decision-supplied address (`new_ruri` / `new_from` / `new_to`)
/// does not read, or a stated From or To is one the INVITE cannot carry as
/// stated (no header value, or a line past the next hop's first-ingress
/// bound), when the relayed one's line passes that bound, and when the target is
/// a sips URI the home may not dial ([`B2buaConfig::may_dial`]): there is no
/// b-leg to originate, and the caller answers the affected leg instead of
/// dialing a fabricated target or an identity nobody stated.
///
/// A `header_updates` statement, set or removal, of a header the mint does
/// not take from a decision ([`HeaderName::stated_at_mint`]) is refused onto
/// `skipped` and reaches no line: the INVITE carries the stack's own, the
/// relayed one, or the line describing the minted body, as though nothing was
/// stated. Every entity header is the minted body's, never a decision's.
///
/// The leg lives on the home `home` names, which its record states: its Via,
/// its Contact, the host of a Call-ID it mints and the default charging host
/// name that home's address (ADR-0080).
#[allow(clippy::too_many_arguments)]
pub fn build_b_leg_on(
    // The call's marks, stamped on the originated b-leg INVITE's Via + Contact.
    marks: CallMarks,
    leg_id: &str,
    a_leg_invite: &SipRequest,
    dest: (String, u16),
    new_ruri: Option<&str>,
    // Identity rewrites (ADR-0017): the b-leg From / To as a name-addr or a bare
    // addr-spec. The B2BUA owns the tags: a `tag` stated on either is dropped.
    // `None` keeps the relayed a-leg URI. The basic path passes `(None, None)`.
    new_from: Option<&str>,
    new_to: Option<&str>,
    (config, home): (&B2buaConfig, Option<&str>),
    ids: &mut TurnIds,
    // Body override: replaces the cloned a-leg body (held SDP, or empty =
    // drop), or attaches parts beside its session description
    // ([`Body::parts`]); `header_updates` set/remove extra headers on the
    // minted INVITE. The basic-B2BUA path passes `(None, &[])`.
    body_override: Option<&Body>,
    header_updates: &[(String, Option<String>)],
    // Capability set advertised on this originated leg
    // (`Allow`/`Supported`/`Accept`), resolved by the caller: declared, else
    // relayed from the originator, else no line (`rules::capabilities`). A
    // `header_updates` entry naming a half is more specific and wins.
    capabilities: &CapabilitySet,
    // RFC 7315 §5.6 charging correlation. `Some` stamps an icid identifying
    // this leg's charging session; `None` stamps none. A vector the originator
    // sent is relayed either way and never re-minted — re-minting it breaks the
    // correlation between the two operators' records.
    charging: Option<&call::features::ChargingVectorFeature>,
    // The option tags this call never offers a leg it originates
    // (`rules::capabilities::withheld_option_tags`): the call-scoped
    // declaration, latched across reroutes, and the armed strategy's own. The
    // assembled `Supported`/`Require` lines are narrowed by them, whatever
    // source stated them — the withhold is the call's incapability and
    // outranks every advertisement.
    withheld_option_tags: &[String],
    // The tags the call offers this leg on the stack's own behalf
    // (`rules::capabilities::offered_option_tags`): stated on the assembled
    // `Supported` line whatever source stated it, before the withhold, which
    // outranks it.
    offered_option_tags: &[String],
    // Leg role (ADR-0014/0016). `None` ⇒ [`LegKind::Destination`]. `adopted` is
    // left `None` so it derives from the kind (`is_adopted`): a `media` leg is
    // unadopted and thus gated out of the generic relay-to-peer fallback.
    kind: Option<call::LegKind>,
    // Whether the caller's INVITE still awaits its final as this leg is
    // dialled: only then may the leg's answer answer it, and only then are the
    // snapshot's clock stamps current (`settle_session_timer`,
    // `RelayScope::from_stored_copy`).
    caller_invite_pending: bool,
    // The turn's clock (ms): the `Timestamp` the INVITE states where the
    // originator's stated one (RFC 3261 §20.38).
    now_ms: i64,
    // Where a stated line the wire cannot carry whole lands instead of the
    // INVITE (ADR-0053): a header line, a part line, a charging host.
    skipped: &mut Vec<WriteRefusal>,
) -> Result<(Leg, OutboundSipEffect), UnreadableAddress> {
    let (home_ip, _) = config.home_address(home);
    let header_updates = &admitted(header_updates, Minted::Request, skipped);
    let stamp = generators::timestamp_value(now_ms);
    // The INVITE is a new request: its next hop reads it at first ingress.
    let first_ingress = &config.parser_limits.first_ingress;
    let scope = if caller_invite_pending {
        relay_scope(a_leg_invite, body_override)
    } else {
        relay_scope(a_leg_invite, body_override).from_stored_copy()
    }
    .with_identity(config.identity_privacy())
    .stamped(Some(&stamp));
    let branch = ids.new_branch();
    let from_tag = ids.new_tag();
    let b_call_id =
        super::call_id::dialled_call_id(leg_id, a_leg_invite.call_id().as_str(), first_ingress)
            .unwrap_or_else(|| format!("{}-{}@{}", leg_id, ids.new_tag(), home_ip));
    let contact = allocate_leg_contact_on((config, home), marks.into(), leg_id);
    // Each rewrite is read here or the leg is not built. `None` keeps the
    // relayed a-leg value, which the parser already accepted.
    let request_uri = match new_ruri {
        Some(text) => address("new_ruri", text)?,
        None => a_leg_invite.request_uri().clone(),
    };
    if !config.may_dial(request_uri.is_secure(), home) {
        return Err(UnreadableAddress {
            field: "transport",
            value: request_uri.to_string(),
            reason: "a sips URI is dialled over TLS (RFC 3261 §26.2.2)".to_string(),
            past: None,
        });
    }
    let from_addr = dialled_identity(
        stated_identity("new_from", new_from)?,
        NameAddr::new(a_leg_invite.from().uri().clone()),
        |addr| dialled_from_line(addr, first_ingress),
        ("new_from", "from"),
    )?;
    let to_addr = dialled_identity(
        stated_identity("new_to", new_to)?,
        NameAddr::new(a_leg_invite.to().uri().clone()),
        |addr| dialled_to_line(addr, first_ingress),
        ("new_to", "to"),
    )?;
    let (body, content_type, entity_headers) = minted_body(a_leg_invite, body_override, skipped);
    // `(name, Some(v))` sets, `(name, None)` removes — either way the name is the
    // caller's and no relayed or configured copy of it rides (see [`removed`]).
    // Neither reaches a STRUCTURAL name (RFC 3261 §16.6): the generator owns
    // those on the leg it mints, so a decision stating one would ride BESIDE the
    // stack's line rather than replace it — two `Max-Forwards`, and a budget the
    // decision could refill.
    // A set the wire cannot carry whole, or a single-valued header set on more
    // than one line (ADR-0053 §7), is skipped, as though never stated.
    let mut extra_headers: Vec<MsgHeader> = decided_sets(header_updates, skipped)
        .into_iter()
        .filter(|h| writable_on_new_request(h, first_ingress, skipped))
        .collect();
    for (name, value) in entity_headers {
        let line = MsgHeader { name: SipStr::owned(&name), value: SipStr::owned(&value) };
        if HeaderName::class_of(&name) != HeaderClass::Structural
            && writable_on_new_request(&line, first_ingress, skipped)
        {
            extra_headers.push(line);
        }
    }
    // Advertise this face's capability set on the originated b-leg INVITE (RFC
    // 3261 §20.5/§20.37/§20.1) — the originator's own, relayed, unless the
    // call declares one; a half nobody stated carries no line. The offer and
    // the withhold narrow the assembled sets after this. Neither clobbers a
    // caller-supplied value from `header_updates`, and a half the caller
    // removed stays off (see [`removed`]).
    for (name, value) in capabilities.lines() {
        if !extra_headers.iter().any(|h| name.matches(&h.name)) && !removed(header_updates, &name) {
            extra_headers.push(MsgHeader {
                name: SipStr::owned(name.as_wire_str()),
                value: SipStr::owned(&value),
            });
        }
    }

    // Names the deployment states must ride, copied from the a-leg INVITE. A
    // name the relay withholds is refused here too, so configuration cannot
    // reach past the transparency rules; a value `header_updates` already set
    // stands (case-insensitive).
    for configured in &config.relay_headers {
        let name = HeaderName::from(configured.as_str());
        if extra_headers.iter().any(|h| name.matches(&h.name))
            || removed(header_updates, &name)
            || !generators::relayable_from(configured, a_leg_invite.headers(), scope)
            || !describes_minted_body(scope, configured)
        {
            continue;
        }
        // Every line of the name rides: a set-like header the originator split
        // over several lines is one set (RFC 3261 §7.3.1).
        for v in a_leg_invite.raw_text(name.clone()) {
            extra_headers.push(MsgHeader { name: SipStr::owned(configured), value: v });
        }
    }

    // RFC 3261 §16.6: every header the originator sent that this stack does not
    // own rides onto the leg it originates — one mint point for BOTH originated
    // legs (the callee leg, and the REFER transfer leg whose `a_leg_invite` is
    // alice's rehydrated snapshot). A name stated above is the more specific
    // statement and stands: an explicit `header_updates` value, then this face's
    // advertisement, then the relayed value.
    let stated = extra_headers.clone();
    for header in generators::relayable_request_headers(a_leg_invite, scope) {
        let name = HeaderName::from(header.name.as_str());
        if !stated.iter().any(|h| name.matches(&h.name))
            && !removed(header_updates, &name)
            && describes_minted_body(scope, header.name.as_str())
        {
            extra_headers.push(header);
        }
    }

    // The call's own offer, then its withhold, on the assembled option-tag
    // sets — after every source has stated its lines, so no later mint of the
    // same names can resurface a withheld tag or lose an offered one; the
    // withhold runs last and outranks the offer.
    apply_offered_option_tags(&mut extra_headers, offered_option_tags);
    apply_withheld_option_tags(&mut extra_headers, withheld_option_tags);

    // RFC 4028: the caller's session timer rides only to a leg whose answer
    // answers the caller's INVITE, and only as far as the leg offers it.
    let takes_part = caller_invite_pending
        && kind.unwrap_or(call::LegKind::Destination) != call::LegKind::Media
        && !withheld_option_tags.iter().any(|t| t.eq_ignore_ascii_case(super::TIMER));
    let leg_offers = generators::offers_session_timer(&extra_headers);
    super::settle_session_timer(&mut extra_headers, a_leg_invite.headers(), takes_part, leg_offers);

    // RFC 7315 §5.6: the element that STARTS a leg generates the identifier its
    // charging session is correlated on. One already on the message — relayed
    // from the originator, or stated by the decision — is that identifier, so
    // this only ever mints where none arrived; a decision removing it mints
    // none.
    if let Some(charging) = charging {
        let name = ChargingVector::header_name();
        if !extra_headers.iter().any(|h| name.matches(&h.name)) && !removed(header_updates, &name) {
            let host = charging.generated_at.clone().unwrap_or_else(|| home_ip.to_string());
            let icid = format!("{}-{}", ids.new_tag(), leg_id);
            let line = MsgHeader {
                name: SipStr::owned(name.as_wire_str()),
                value: SipStr::owned(&ChargingVector::new(icid, host).to_wire()),
            };
            if writable_on_new_request(&line, first_ingress, skipped) {
                extra_headers.push(line);
            }
        }
    }

    // The via-extension's offer flag reads the minted body as `sdp()` will.
    let offer = description_in(&body, content_type.as_ref(), &extra_headers).is_some();
    let opts = GenerateOutOfDialogRequestOpts {
        request_uri: Some(request_uri.clone()),
        call_id: b_call_id.clone(),
        from: Some(header::From::new(from_addr.clone()).with_tag(SipStr::owned(&from_tag))),
        to: Some(header::To::new(to_addr.clone())),
        cseq: 1,
        via: Some(dialling_via_on(
            (config, home),
            marks,
            leg_id,
            super::RequestFacts { method: "INVITE", uri: &request_uri.text(), route: "", offer },
            branch.clone(),
        )),
        contact: stated_contact(&contact),
        // §16.6 step 3: the originated leg continues the budget of the INVITE
        // that caused it rather than refilling — a B2BUA that restated 70 would
        // let a routing loop through it run forever. A REFER transfer leg reads
        // the rehydrated a-leg INVITE, so each turn of a REFER loop starts one
        // lower too.
        max_forwards: Some(hops::forwarded_max_forwards(a_leg_invite).value()),
        body,
        content_type,
        extra_headers,
    };
    let invite = generators::generate_out_of_dialog_request(OutOfDialogMethod::Invite, &opts)?;
    // Behind the front proxy, the b-leg INVITE traverses the proxy: preload a
    // plain loose Route and make the wire destination the proxy (R-URI stays the
    // callee). The proxy classifies the initial INVITE worker-outbound from the
    // top Via and double-record-routes the dialog. `wire_dest` drives the client
    // transaction's send + retransmits; the preloaded Route rides the snapshot so
    // retransmits carry it too.
    let (invite, wire_dest) = apply_b_leg_egress(config, leg_id, &[], invite, dest.clone());
    held_to_first_ingress(&invite, head_bound(config))?;

    // The `call` crate stores dialog identity as text (ADR-0008), so the values
    // this INVITE was built from are written down as the bytes it carries: the
    // addresses whole, display names included, the tags kept apart.
    let local_addr = header::From::new(from_addr).to_wire();
    let remote_addr = header::To::new(to_addr).to_wire();
    let request_uri = request_uri.text().into_owned();

    let dialled = call::RequestRecord {
        relayed_by: marks.owners.this.clone(),
        deadline_ms: Some(config.invite_bound_ends_at(now_ms)),
        ..call::RequestRecord::dialled(
            i64::from(invite.cseq().seq()),
            Some(call::SentRequest {
                branch: branch.clone(),
                image: invite.image().to_vec(),
                destination: call::HostPort { host: wire_dest.0.clone(), port: wire_dest.1 },
            }),
            call::OutboundInvite::new(from_tag, now_ms),
        )
    };
    let leg = Leg {
        leg_id: leg_id.to_string(),
        call_id: b_call_id,
        source: RemoteInfo { address: dest.0.clone(), port: dest.1 },
        dialogs: Default::default(),
        local_uri: Some(local_addr),
        remote_uri: Some(remote_addr),
        contact,
        invite_request_uri: Some(request_uri),
        // Each dialog a response to this INVITE creates reads its image, for
        // its ACK-for-2xx / RAck CSeq (RFC 3261 §13.2.2.4 / RFC 3262 §7.2).
        invite: Some(dialled),
        own_tag: None,
        ext: None,
        kind: Some(kind.unwrap_or(call::LegKind::Destination)),
        // Derive adoption from the kind (don't pin it): Destination ⇒ adopted,
        // Media ⇒ unadopted. See `call::helpers::is_adopted`.
        adopted: None,
        in_session_timer: Some(takes_part),
        attempt: None,
        ring: call::Ring::Silent,
        messages: Default::default(),
        sdp_session: Default::default(),
        sdp_facts: Default::default(),
        home: home.map(str::to_string),
        peer: None,
        zone: None,
        came_elsewhere: Vec::new(),
    };

    let effect = OutboundSipEffect {
        body: OutboundBody::Request(invite),
        mode: OutboundTxnMode::NewClient(TxnKind::Invite),
        destination: wire_dest,
        label: format!("b-leg INVITE ({leg_id})"),
        leg_id: Some(leg_id.to_string()),
        // The originator's INVITE forwarded, unless the decision put its own
        // body on it — then the offer, and the message, are this stack's; a
        // body composed around attached parts is this stack's too.
        provenance: match body_override {
            Some(_) => Provenance::Authored,
            None => Provenance::Relayed,
        },
        from_leg: None,
    };
    Ok((leg, effect))
}
