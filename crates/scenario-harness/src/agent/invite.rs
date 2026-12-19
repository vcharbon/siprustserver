//! [`Invite`] — the initial (dialog-creating) INVITE builder. Its `send`
//! returns the UAC-side [`ClientInvite`](super::ClientInvite) transaction,
//! which lives in [`super::client_invite`].

use crate::head_quirks::HeadQuirks;
use std::collections::HashMap;
use std::net::SocketAddr;

use sip_message::generators::{
    generate_out_of_dialog_request, GenerateOutOfDialogRequestOpts, OutOfDialogMethod, StackDialog,
};
use sip_message::header::{self, HeaderName, MediaType};
use sip_message::{DelayedAutomatic, SipHeader, SipMessage};
use sip_template::{
    apply_name_forms, apply_remote_target_emits, emitted_wire, EmitOpts, MessageTemplate,
};

use super::client_invite::ClientInvite;
use super::party::Party;
use super::step::{unwrap_step, StepError};
use super::ua::{from_of, media_type, to_of, uri_of};
use super::Agent;

/// Builder for an outgoing INVITE (lets the SDP offer be attached fluently).
pub struct Invite<'a> {
    caller: &'a Agent,
    peer: &'a Agent,
    sdp: Option<String>,
    /// Raw body bytes from a [`MessageTemplate`] (overrides `sdp` when set) — the
    /// captured payload emitted verbatim, its Content-Type carried as a frozen
    /// header rather than stamped by the generator.
    template_body: Option<Vec<u8>>,
    /// The media type [`with_body`](Self::with_body) states for its bytes.
    content_type: Option<MediaType>,
    /// A template body carried NO Content-Type: suppress the generator's default
    /// `application/sdp` stamp so a captured bodyless-typed / non-SDP payload
    /// replays with the Content-Type the capture actually had (none).
    suppress_default_ct: bool,
    /// `(canonical, wire)` name-forms for the stack-regenerated headers the
    /// capture wrote compact (`("Via","v")`, …) — applied to the WIRE copy only.
    name_forms: Vec<(String, String)>,
    /// `(canonical, captured_value)` remote-target headers (Contact) whose
    /// captured user + params ride the bound socket's host:port — WIRE copy only.
    remote_emits: Vec<(String, String)>,
    extra_headers: Vec<SipHeader>,
    /// Wire destination override — the INVITE is *addressed* to `peer` (its
    /// Contact is the Request-URI) but *sent* here. Set by [`Invite::through`]
    /// to route an initial INVITE via a proxy/LB.
    wire_dst: Option<SocketAddr>,
    /// Optional From/To/Request-URI overrides — the seam an E2E *Test case*
    /// uses to drive From/To/R-URI from input data (numbers) instead of the
    /// default `sip:name@ip` agent identities. `None` keeps the default.
    from_uri: Option<String>,
    to_uri: Option<String>,
    request_uri: Option<String>,
    /// The From and To display names, raw text the writer quotes.
    from_display: Option<String>,
    to_display: Option<String>,
    /// The hop count this INVITE states; `None` states the RFC 3261 §8.1.1.6
    /// default. A test drives it to reach a receiver's §16.6 hop gate.
    max_forwards: Option<u32>,
    /// A declared `delayed-automatic` deviation carried onto the
    /// [`ClientInvite`] (honoured by `ack`/`ack_delayed`).
    delayed_automatic: Option<DelayedAutomatic>,
    /// What the datagram is edited with on its way out; the transaction keeps
    /// the INVITE as built.
    wire_edit: Option<fn(&str) -> String>,
    /// The lawful oddities its header block is spelled with on the datagram.
    head_quirks: HeadQuirks,
    /// The `(Call-ID, From tag)` the dialog is created under; `None` mints both.
    identity: Option<(String, String)>,
    /// The Call-ID the dialog is created under when no `identity` is set;
    /// `None` mints one.
    call_id: Option<String>,
    /// The INVITE's CSeq number; `None` is the caller's first
    /// ([`Party::first_cseq`]). A retry of an earlier INVITE
    /// under the same identity states the next one (RFC 3261 §8.1.3.5).
    cseq: Option<u32>,
    /// The Contact URI this INVITE states; `None` names the caller's socket.
    contact: Option<String>,
}

impl<'a> Invite<'a> {
    pub(super) fn new(caller: &'a Agent, peer: &'a Agent) -> Self {
        Invite {
            caller,
            peer,
            sdp: None,
            content_type: None,
            template_body: None,
            suppress_default_ct: false,
            name_forms: vec![],
            remote_emits: vec![],
            extra_headers: vec![],
            wire_dst: None,
            from_uri: None,
            to_uri: None,
            request_uri: None,
            from_display: None,
            to_display: None,
            max_forwards: None,
            delayed_automatic: None,
            wire_edit: None,
            head_quirks: HeadQuirks::NONE,
            identity: None,
            call_id: None,
            cseq: None,
            contact: None,
        }
    }

    /// Attach an SDP offer body.
    pub fn with_sdp(mut self, sdp: &str) -> Self {
        self.sdp = Some(sdp.to_string());
        self
    }

    /// Attach a body of any media type, byte-exact — a `multipart/mixed`
    /// offer framing SDP beside another part, a non-SDP payload.
    pub fn with_body(mut self, content_type: &str, bytes: Vec<u8>) -> Self {
        self.template_body = Some(bytes);
        self.content_type = Some(media_type(content_type));
        self
    }

    /// Declare a `delayed-automatic` deviation carried onto the resulting
    /// [`ClientInvite`]: its `ack`/`ack_delayed` holds the automatic ACK-to-2xx
    /// for this long (the peer retransmits the 2xx meanwhile). Sugar over
    /// [`DelayedAutomatic::ack_after`].
    pub fn delayed_ack(mut self, delay: std::time::Duration) -> Self {
        self.delayed_automatic = Some(DelayedAutomatic::ack_after(delay.as_millis() as u64));
        self
    }

    /// Emit this INVITE from a captured [`MessageTemplate`]: the stack
    /// regenerates the tier-1 dialog fields (Via + branch, Call-ID, From/To tags,
    /// CSeq, Max-Forwards, Content-Length, Contact, Request-URI) while every
    /// frozen header rides verbatim (value bytes, name casing, duplicate-header
    /// layout). The captured body is emitted as-is; its `Content-Type`, being a
    /// frozen header, is carried rather than stamped by the generator.
    ///
    /// The template's start line must be a request of method `INVITE`. See
    /// [`EmitOpts`] for the v1 header-order limitation. Automatic/dedicated-
    /// primitive messages (`ACK`/`CANCEL`) take no template in v1 (see
    /// [`MessageTemplate`]).
    pub fn template(mut self, tmpl: &MessageTemplate, opts: EmitOpts) -> Self {
        // v1: casing + duplicate-header layout are always preserved for frozen
        // headers; `preserve_order` requests nothing further yet (see EmitOpts).
        let EmitOpts { preserve_order: _ } = opts;
        assert!(
            matches!(tmpl.method(), Some(sip_message::Method::Invite)),
            "Invite::template requires an INVITE request template, got {:?}",
            tmpl.start()
        );
        let frozen = tmpl.frozen_headers();
        // A replay emits the header block it captured: a template that states a
        // media type in ANY spelling keeps that line and the stack adds none, and
        // one that states none must not gain the stack's default.
        self.suppress_default_ct = !frozen.iter().any(|h| HeaderName::ContentType.matches(&h.name));
        // Append AFTER any prior `with_header` entries — never drop them.
        self.extra_headers.extend(frozen);
        self.template_body = Some(tmpl.body().to_vec());
        // Compact wire name-forms for the stack-regenerated headers (Via/From/…).
        self.name_forms.extend(tmpl.regenerated_name_forms());
        // Remote-target (Contact) captured user + params over the bound host:port.
        self.remote_emits = tmpl.remote_target_emits();
        self
    }

    /// Attach an arbitrary extra header on the initial INVITE (e.g. `Supported:
    /// 100rel, timer` to drive the 18x-management strategies).
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.extra_headers
            .push(SipHeader { name: name.to_string().into(), value: value.to_string().into() });
        self
    }

    /// Override the From URI (e.g. `"sip:+15551234567@example.com"`) — drives
    /// From from Test-case input instead of the default `sip:caller@ip`.
    pub fn from(mut self, uri: impl Into<String>) -> Self {
        self.from_uri = Some(uri.into());
        self
    }

    /// Override the To URI — drives To from Test-case input. The To URI also
    /// seeds the dialog's remote URI.
    pub fn to(mut self, uri: impl Into<String>) -> Self {
        self.to_uri = Some(uri.into());
        self
    }

    /// Override the Request-URI — drives the R-URI from Test-case input. The
    /// INVITE is still *sent* to the peer/`through` wire destination.
    pub fn ruri(mut self, uri: impl Into<String>) -> Self {
        self.request_uri = Some(uri.into());
        self
    }

    /// State `display` as the From display name, over any the From URI text
    /// carries. Raw text: the writer quotes it and escapes `"`, `\` and
    /// controls (RFC 3261 §25.1).
    pub fn from_display(mut self, display: impl Into<String>) -> Self {
        self.from_display = Some(display.into());
        self
    }

    /// State `display` as the To display name, as
    /// [`from_display`](Self::from_display) does for From.
    pub fn to_display(mut self, display: impl Into<String>) -> Self {
        self.to_display = Some(display.into());
        self
    }

    /// Spell each header named `canonical` as `wire` on the datagram; of two
    /// forms naming one header, the first added wins, a
    /// [`template`](Self::template)'s included. The transaction keeps the
    /// canonical spelling its ACK and CANCEL are built from.
    pub fn with_name_forms(mut self, forms: &[(String, String)]) -> Self {
        self.name_forms.extend_from_slice(forms);
        self
    }

    /// State a hop count other than the §8.1.1.6 default — `0` reaches the
    /// receiver's §16.6 hop gate.
    pub fn max_forwards(mut self, hops: u32) -> Self {
        self.max_forwards = Some(hops);
        self
    }

    /// Create the dialog under `call_id` and From tag `from_tag` instead of the
    /// ones the caller mints, so a peer bound to them before the dial knows
    /// the dialog. The test owns their uniqueness (RFC 3261 §8.1.1.4, §19.3).
    pub fn identity(mut self, call_id: impl Into<String>, from_tag: impl Into<String>) -> Self {
        self.identity = Some((call_id.into(), from_tag.into()));
        self
    }

    /// Create the dialog under `call_id`, the From tag still minted. The test
    /// owns its uniqueness (RFC 3261 §8.1.1.4); an [`identity`](Self::identity)
    /// takes precedence.
    pub fn with_call_id(mut self, call_id: impl Into<String>) -> Self {
        self.call_id = Some(call_id.into());
        self
    }

    /// State the INVITE's CSeq number: a retry under an earlier INVITE's
    /// identity carries the next one (RFC 3261 §8.1.3.5).
    pub fn cseq(mut self, cseq: u32) -> Self {
        self.cseq = Some(cseq);
        self
    }

    /// State `uri` as this INVITE's Contact, the dialog's remote target at
    /// the peer (RFC 3261 §12.1.1): a user part holding `;` or escapes
    /// (§25.1), or a host that is no socket of the caller's.
    pub fn with_contact(mut self, uri: impl Into<String>) -> Self {
        self.contact = Some(uri.into());
        self
    }

    /// Send the initial INVITE to `proxy` instead of directly to the peer (the
    /// Request-URI still targets the peer). Used to drive an LB/record-routing
    /// proxy; subsequent in-dialog requests then follow the route set learned
    /// from the proxy's Record-Route automatically.
    pub fn through(mut self, proxy: SocketAddr) -> Self {
        self.wire_dst = Some(proxy);
        self
    }

    /// Edit the head of the datagram this INVITE leaves as: a shape the builder
    /// does not write. The transaction keeps the INVITE as built, so what the
    /// edit changes stays RFC-valid only if the test keeps it so.
    pub fn wire_edit(mut self, edit: fn(&str) -> String) -> Self {
        self.wire_edit = Some(edit);
        self
    }

    /// Spell the datagram's header block under `quirks`
    /// ([`crate::head_quirks`]); the transaction keeps the INVITE as built.
    pub fn with_head_quirks(mut self, quirks: HeadQuirks) -> Self {
        self.head_quirks = quirks;
        self
    }

    /// Generate the INVITE (all headers filled in), send it, and return the
    /// client transaction handle. Panics on a transport failure — use
    /// [`try_send`](Self::try_send) where a refused send is an outcome.
    pub async fn send(self) -> ClientInvite {
        unwrap_step(self.try_send().await)
    }

    /// Fallible [`send`](Self::send): a send the network refuses is
    /// [`StepError::Transport`].
    pub async fn try_send(self) -> Result<ClientInvite, StepError> {
        let caller = self.caller;
        let peer = self.peer;
        let wire_dst = self.wire_dst.unwrap_or(peer.addr);
        let (call_id, from_tag) = self.identity.clone().unwrap_or_else(|| {
            let call_id = (self.call_id.clone())
                .unwrap_or_else(|| caller.ids.call_id(&caller.name, caller.addr.ip()));
            (call_id, caller.tag())
        });
        // Default identities are the agent URIs / a peer-addressed R-URI; a Test
        // case may override any of From/To/R-URI from its input data.
        let request_uri = self.request_uri.clone().unwrap_or_else(|| {
            format!("sip:{}@{}:{}", peer.name, peer.addr.ip(), peer.addr.port())
        });
        let from_uri = self.from_uri.clone().unwrap_or_else(|| caller.uri.clone());
        let to_uri = self.to_uri.clone().unwrap_or_else(|| peer.uri.clone());

        let opts = GenerateOutOfDialogRequestOpts {
            request_uri: Some(uri_of(&request_uri)),
            call_id: call_id.clone(),
            from: Some(match self.from_display.as_deref() {
                Some(display) => from_of(&from_uri, &from_tag).with_display(display),
                None => from_of(&from_uri, &from_tag),
            }),
            to: Some(match self.to_display.as_deref() {
                Some(display) => to_of(&to_uri).with_display(display),
                None => to_of(&to_uri),
            }),
            cseq: self.cseq.unwrap_or(Party::Caller.first_cseq()),
            via: Some(caller.via()),
            contact: Some(match &self.contact {
                Some(uri) => header::Contact::from_uri(uri_of(uri)),
                None => caller.contact(),
            }),
            max_forwards: Some(self.max_forwards.unwrap_or(70)),
            // A captured template body (raw bytes, any Content-Type) overrides
            // the SDP-string offer; its Content-Type rides as a frozen header.
            body: self
                .template_body
                .clone()
                .or_else(|| self.sdp.as_deref().map(str::as_bytes).map(<[u8]>::to_vec))
                .unwrap_or_default(),
            content_type: self.content_type.clone(),
            extra_headers: self.extra_headers.clone(),
        };
        let mut invite = generate_out_of_dialog_request(OutOfDialogMethod::Invite, &opts)
            .expect("the scenario's INVITE");
        if self.suppress_default_ct {
            invite = invite
                .thaw()
                .remove(&HeaderName::ContentType)
                .freeze()
                .expect("dropping the stack's media type leaves a complete INVITE");
        }
        // Send a WIRE copy with the captured compact names on the tier-1 lines;
        // `invite` keeps the canonical spelling the §17.1.1.3 ACK / §9.1 CANCEL
        // are built from.
        let msg = SipMessage::Request(invite.clone());
        let headers = apply_remote_target_emits(
            &apply_name_forms(msg.headers(), &self.name_forms),
            &self.remote_emits,
        );
        let invite_wire = emitted_wire(&msg, &headers);
        let invite_wire = match self.wire_edit {
            Some(edit) => edit(&String::from_utf8_lossy(&invite_wire)).into_bytes(),
            None => invite_wire,
        };
        let invite_wire = self.head_quirks.apply(&invite_wire);
        caller.try_send_emitted(&msg, &invite_wire, wire_dst).await?;

        let dialog = StackDialog {
            call_id,
            local_tag: from_tag,
            remote_tag: String::new(),
            local_uri: from_uri,
            remote_uri: to_uri,
            remote_target: request_uri,
            local_cseq: self.cseq.unwrap_or(Party::Caller.first_cseq()),
            route_set: vec![],
        };
        Ok(ClientInvite {
            agent: caller.clone(),
            fallback_addr: peer.addr,
            wire_dst,
            original_invite: invite,
            invite_wire,
            dialog,
            fork_cseq: HashMap::new(),
            delayed_automatic: self.delayed_automatic,
        })
    }
}
