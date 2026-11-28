//! [`OutOfDialogRequest`] — the any-method out-of-dialog builder (OPTIONS,
//! MESSAGE, REGISTER, …), including the RFC 3261 §22.2 authenticated send.
//! The dialog-creating INVITE has its own builder in [`super::client_invite`].

use std::net::SocketAddr;

use sip_message::generators::{
    generate_out_of_dialog_request, GenerateOutOfDialogRequestOpts, OutOfDialogMethod,
};
use sip_message::header::{HeaderName, MediaType};
use sip_message::{SipHeader, SipMessage, SipResponse};
use sip_template::{
    apply_name_forms, apply_remote_target_emits, emitted_wire, EmitOpts, MessageTemplate,
};

use super::client_txn::{recv_response_raw, TxnKey};
use super::dialog::InDialogTxn;
use super::party::Party;
use super::step::{unwrap_step, StepError};
use super::ua::{from_of, media_type, to_of, uri_of};
use super::Agent;
use crate::realcall::auth::{parse_challenge, ChallengeResponder};

/// Builder for a generic out-of-dialog request (any [`OutOfDialogMethod`]) —
/// see [`Agent::request`]. Mirrors [`Invite`](super::Invite)'s knobs (extra
/// headers, optional body, `through` wire routing, From/To/R-URI overrides)
/// with a **fallible** send for the load lane.
pub struct OutOfDialogRequest<'a> {
    caller: &'a Agent,
    peer: &'a Agent,
    method: OutOfDialogMethod,
    body: Option<Vec<u8>>,
    /// Content-Type for a non-empty body (defaults to `application/sdp`).
    content_type: Option<MediaType>,
    extra_headers: Vec<SipHeader>,
    /// A template body carried NO Content-Type: suppress the generator's default
    /// `application/sdp` stamp (see [`Invite::template`](super::Invite::template)).
    suppress_default_ct: bool,
    /// `(canonical, wire)` name-forms for stack-regenerated headers the capture
    /// wrote compact — applied to the WIRE copy only.
    name_forms: Vec<(String, String)>,
    /// `(canonical, captured_value)` remote-target headers (Contact) — captured
    /// user + params over the bound socket's host:port; WIRE copy only.
    remote_emits: Vec<(String, String)>,
    /// Wire destination override (send via a proxy/SUT; R-URI still targets peer).
    wire_dst: Option<SocketAddr>,
    from_uri: Option<String>,
    to_uri: Option<String>,
    request_uri: Option<String>,
    /// The Call-ID the request states; `None` draws one from the caller.
    call_id: Option<String>,
}

impl<'a> OutOfDialogRequest<'a> {
    pub(super) fn new(caller: &'a Agent, peer: &'a Agent, method: OutOfDialogMethod) -> Self {
        OutOfDialogRequest {
            caller,
            peer,
            method,
            body: None,
            content_type: None,
            extra_headers: vec![],
            suppress_default_ct: false,
            name_forms: vec![],
            remote_emits: vec![],
            wire_dst: None,
            from_uri: None,
            to_uri: None,
            request_uri: None,
            call_id: None,
        }
    }

    /// Attach an SDP body (`Content-Type: application/sdp`).
    pub fn with_sdp(mut self, sdp: &str) -> Self {
        self.body = Some(sdp.as_bytes().to_vec());
        self.content_type = None;
        self
    }

    /// Attach an arbitrary body with an explicit Content-Type.
    pub fn with_body(mut self, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self.content_type = Some(media_type(content_type));
        self
    }

    /// Attach an arbitrary extra header. Repeatable; order preserved.
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.extra_headers
            .push(SipHeader { name: name.to_string().into(), value: value.to_string().into() });
        self
    }

    /// Emit this out-of-dialog request from a captured [`MessageTemplate`]: freeze
    /// the template's non-tier-1 headers (verbatim value/casing/duplicate layout)
    /// and its body, leaving the stack to regenerate the mechanical fields (Via +
    /// branch, Call-ID, From-tag, CSeq, Max-Forwards, Content-Length, Contact).
    /// The template's request method must match this builder's method; the
    /// captured `Content-Type` rides as a frozen header. See [`EmitOpts`] for the
    /// v1 header-order limitation.
    pub fn template(mut self, tmpl: &MessageTemplate, opts: EmitOpts) -> Self {
        // v1: casing + duplicate-header layout are always preserved for frozen
        // headers; `preserve_order` requests nothing further yet (see EmitOpts).
        let EmitOpts { preserve_order: _ } = opts;
        assert_eq!(
            tmpl.method().and_then(|m| OutOfDialogMethod::try_from(m).ok()),
            Some(self.method),
            "OutOfDialogRequest::template method mismatch: builder is {:?}, template is {:?}",
            self.method,
            tmpl.start()
        );
        let frozen = tmpl.frozen_headers();
        // A replay emits the header block it captured: a template that states a
        // media type in ANY spelling keeps that line and the stack adds none, and
        // one that states none must not gain the stack's default.
        self.suppress_default_ct = !frozen.iter().any(|h| HeaderName::ContentType.matches(&h.name));
        // Append AFTER any prior `with_header` entries — never drop them.
        self.extra_headers.extend(frozen);
        self.body = Some(tmpl.body().to_vec());
        self.content_type = None;
        self.name_forms = tmpl.regenerated_name_forms();
        self.remote_emits = tmpl.remote_target_emits();
        self
    }

    /// Send the request to `proxy` instead of directly to the peer (the
    /// Request-URI still targets the peer) — the same wire routing as
    /// [`Invite::through`](super::Invite::through).
    pub fn through(mut self, proxy: SocketAddr) -> Self {
        self.wire_dst = Some(proxy);
        self
    }

    /// Override the From URI.
    pub fn from(mut self, uri: impl Into<String>) -> Self {
        self.from_uri = Some(uri.into());
        self
    }

    /// Override the To URI.
    pub fn to(mut self, uri: impl Into<String>) -> Self {
        self.to_uri = Some(uri.into());
        self
    }

    /// Override the Request-URI.
    pub fn ruri(mut self, uri: impl Into<String>) -> Self {
        self.request_uri = Some(uri.into());
        self
    }

    /// State `call_id` as the request's Call-ID, for a header that names it.
    pub fn with_call_id(mut self, call_id: impl Into<String>) -> Self {
        self.call_id = Some(call_id.into());
        self
    }

    /// Generate the request (all mechanical headers filled in), send it
    /// **fallibly**, and return the client transaction to
    /// [`try_expect`](InDialogTxn::try_expect) the response on. A transport
    /// failure surfaces as [`StepError::Transport`], never a panic.
    pub async fn try_send(self) -> Result<InDialogTxn, StepError> {
        let caller = self.caller;
        let peer = self.peer;
        let wire_dst = self.wire_dst.unwrap_or(peer.addr);
        let request_uri = self.request_uri.unwrap_or_else(|| {
            format!("sip:{}@{}:{}", peer.name, peer.addr.ip(), peer.addr.port())
        });
        let opts = GenerateOutOfDialogRequestOpts {
            request_uri: Some(uri_of(&request_uri)),
            call_id: self
                .call_id
                .unwrap_or_else(|| caller.ids.call_id(&caller.name, caller.addr.ip())),
            from: Some(from_of(
                &self.from_uri.unwrap_or_else(|| caller.uri.clone()),
                &caller.tag(),
            )),
            to: Some(to_of(&self.to_uri.unwrap_or_else(|| peer.uri.clone()))),
            cseq: Party::Caller.first_cseq(),
            via: Some(caller.via()),
            contact: Some(caller.contact()),
            max_forwards: Some(70),
            body: self.body.unwrap_or_default(),
            content_type: self.content_type,
            extra_headers: self.extra_headers,
        };
        let mut req =
            generate_out_of_dialog_request(self.method, &opts).expect("an out-of-dialog request");
        if self.suppress_default_ct {
            req = req
                .thaw()
                .remove(&HeaderName::ContentType)
                .freeze()
                .expect("dropping the stack's media type leaves a complete request");
        }
        // Send a WIRE copy with the captured compact names; retain canonical
        // `req` for the §17.1.1.3 ACK.
        let msg = SipMessage::Request(req.clone());
        let headers = apply_remote_target_emits(
            &apply_name_forms(msg.headers(), &self.name_forms),
            &self.remote_emits,
        );
        caller.try_send_emitted(&msg, &emitted_wire(&msg, &headers), wire_dst).await?;
        Ok(InDialogTxn::new(
            caller.clone(),
            TxnKey::of(&req),
            // An out-of-dialog INVITE's non-2xx final takes a txn-layer ACK
            // (§17.1.1.3) — retain the request so the txn can build it.
            matches!(self.method, OutOfDialogMethod::Invite).then_some(req),
            wire_dst,
        ))
    }

    /// Panicking [`try_send`](Self::try_send) for functional tests.
    pub async fn send(self) -> InDialogTxn {
        unwrap_step(self.try_send().await)
    }

    /// **RFC 3261 §22.2 authenticated send** — the out-of-dialog twin of the
    /// INVITE choreography's auth retry (see [`crate::realcall::auth`]), for a
    /// REGISTER / OPTIONS shape against a challenging registrar. Sends the
    /// request, awaits its `expect` final; if it is a `401`/`407` and `responder`
    /// is `Some`, adds the credential (a non-INVITE final needs no ACK,
    /// RFC 3261 §17.1.2.2), bumps the CSeq, and resends ONCE with a fresh Via
    /// branch, then awaits again. `responder == None` (the default) makes this a
    /// plain send-and-await with no retry — a `401`/`407` surfaces as
    /// `WrongStatus`, exactly as `try_send` + `try_expect` would.
    pub async fn try_send_authed(
        self,
        responder: Option<&dyn ChallengeResponder>,
        expect: u16,
    ) -> Result<SipResponse, StepError> {
        let caller = self.caller.clone();
        let peer = self.peer;
        let wire_dst = self.wire_dst.unwrap_or(peer.addr);
        let request_uri = self.request_uri.clone().unwrap_or_else(|| {
            format!("sip:{}@{}:{}", peer.name, peer.addr.ip(), peer.addr.port())
        });
        let mut opts = GenerateOutOfDialogRequestOpts {
            request_uri: Some(uri_of(&request_uri)),
            call_id: self
                .call_id
                .clone()
                .unwrap_or_else(|| caller.ids.call_id(&caller.name, caller.addr.ip())),
            from: Some(from_of(
                &self.from_uri.clone().unwrap_or_else(|| caller.uri.clone()),
                &caller.tag(),
            )),
            to: Some(to_of(&self.to_uri.clone().unwrap_or_else(|| peer.uri.clone()))),
            cseq: Party::Caller.first_cseq(),
            via: Some(caller.via()),
            contact: Some(caller.contact()),
            max_forwards: Some(70),
            body: self.body.clone().unwrap_or_default(),
            content_type: self.content_type.clone(),
            extra_headers: self.extra_headers.clone(),
        };
        let method = self.method;

        // At most ONE authenticated resend.
        let mut auth_retries_left: u8 = if responder.is_some() { 1 } else { 0 };
        loop {
            let mut req =
                generate_out_of_dialog_request(method, &opts).expect("an out-of-dialog request");
            if self.suppress_default_ct {
                req = req
                    .thaw()
                    .remove(&HeaderName::ContentType)
                    .freeze()
                    .expect("dropping the stack's media type leaves a complete request");
            }
            let msg = SipMessage::Request(req);
            let headers = apply_remote_target_emits(
                &apply_name_forms(msg.headers(), &self.name_forms),
                &self.remote_emits,
            );
            caller.try_send_emitted(&msg, &emitted_wire(&msg, &headers), wire_dst).await?;
            // Raw-receive so a 401/407 keeps its challenge header (a real digest
            // responder reads `nonce`/`realm` off it); a matching final returns
            // straight away, an unsolicited 100 is absorbed.
            let resp = recv_response_raw(&caller).await?;
            if resp.status() == expect {
                return Ok(resp);
            }
            let is_challenge = matches!(resp.status(), 401 | 407);
            // Not a retriable challenge (or no retry budget): surface the
            // deviation exactly as `try_expect(expect)` would.
            if !(is_challenge && auth_retries_left > 0 && responder.is_some()) {
                return Err(StepError::WrongStatus {
                    who: caller.name.clone(),
                    expected: expect,
                    got: resp.status(),
                    reason: resp.reason().to_string(),
                });
            }
            let responder = responder.expect("guarded above");
            let challenge = parse_challenge(&resp).unwrap_or(crate::realcall::auth::Challenge {
                status: resp.status(),
                header_value: String::new(),
            });
            // Responder declines → surface the challenge as a plain deviation.
            let Some(credential) = responder.respond(&challenge, method.as_str(), &request_uri)
            else {
                return Err(StepError::WrongStatus {
                    who: caller.name.clone(),
                    expected: expect,
                    got: resp.status(),
                    reason: resp.reason().to_string(),
                });
            };
            // A non-INVITE final needs no ACK (§17.1.2.2). Resend with the
            // credential, a bumped CSeq, and a fresh Via branch (a new
            // transaction, §22.2).
            opts.cseq += 1;
            opts.via = Some(caller.via());
            let credential_name = HeaderName::from(challenge.credential_header());
            opts.extra_headers.retain(|h| !credential_name.matches(&h.name));
            opts.extra_headers.push(SipHeader {
                name: challenge.credential_header().to_string().into(),
                value: credential.into(),
            });
            auth_retries_left -= 1;
        }
    }
}
