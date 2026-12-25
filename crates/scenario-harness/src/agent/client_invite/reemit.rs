//! An INVITE a UAC sent, sent again on its Call-ID as a new transaction once
//! its call got a final: a new top-Via branch, a CSeq and a From tag of the
//! caller's choosing, every other header as it first left.

use std::collections::HashMap;
use std::net::SocketAddr;

use sip_message::generators::StackDialog;
use sip_message::header::{CSeq, HeaderName, Via};
use sip_message::sip_str::SipStr;
use sip_message::SipMessage;

use super::super::step::StepError;
use super::super::Agent;
use super::ClientInvite;
use crate::absorption::Image;

/// What a re-emitted INVITE changes on the one it re-emits.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reemission {
    /// Its CSeq number.
    pub cseq: u32,
    /// It takes a From tag of its own; the first one's otherwise.
    pub new_tag: bool,
    /// The sent-by port its Via names in place of the UA's own, `rport`
    /// asked (RFC 3581 §4) so the answer still reaches the UA's socket.
    pub sent_by_port: Option<u16>,
    /// It leaves out every `Require`: the retry a 420 asks for omits the
    /// extensions the 420 named (RFC 3261 §8.1.3.5).
    pub drops_require: bool,
}

impl ClientInvite {
    /// Send the INVITE `agent` sent as `image` again as a new transaction
    /// changed as `how` says, toward where it first went, and hand back that
    /// transaction.
    pub(crate) async fn try_reemit(
        agent: &Agent,
        image: &Image,
        how: Reemission,
    ) -> Result<ClientInvite, StepError> {
        let invite = match agent.txn.read(&image.wire) {
            Ok(SipMessage::Request(invite)) => invite,
            _ => {
                let detail = "the INVITE to re-emit does not read back".to_string();
                return Err(StepError::Unparseable { who: agent.name.clone(), detail });
            }
        };
        let wire_dst = image.dst;
        let from_tag = match how.new_tag {
            true => agent.tag(),
            false => invite.from().tag().unwrap_or_default().to_string(),
        };
        let mut draft = invite
            .thaw()
            .set(reemitted_via(agent, how.sent_by_port))
            .set(CSeq::new(how.cseq, invite.method().clone()))
            .set(invite.from().clone().with_tag(SipStr::owned(&from_tag)));
        if how.drops_require {
            draft = draft.remove(&HeaderName::from("Require"));
        }
        let resent = draft.freeze().map_err(|e| StepError::Unparseable {
            who: agent.name.clone(),
            detail: format!("the re-emitted INVITE did not freeze: {e}"),
        })?;
        agent.try_send_wire(resent.image(), wire_dst).await?;
        let dialog = StackDialog {
            call_id: resent.call_id().to_string(),
            local_tag: from_tag,
            remote_tag: String::new(),
            local_uri: resent.from().uri().to_string(),
            remote_uri: resent.to().uri().to_string(),
            remote_target: resent.request_uri().to_string(),
            local_cseq: how.cseq,
            route_set: vec![],
        };
        Ok(ClientInvite {
            agent: agent.clone(),
            fallback_addr: wire_dst,
            wire_dst,
            invite_wire: resent.image().to_vec(),
            original_invite: resent,
            dialog,
            fork_cseq: HashMap::new(),
            delayed_automatic: None,
        })
    }

    /// The top-Via branch the INVITE went under: its transaction's key
    /// (RFC 3261 §17.1.3).
    pub(crate) fn branch(&self) -> String {
        self.original_invite.top_via().branch().unwrap_or_default().to_string()
    }
}

/// The Via of a re-emitted INVITE: the UA's own under a fresh branch, or one
/// naming `port` as its sent-by and asking for `rport`.
fn reemitted_via(agent: &Agent, port: Option<u16>) -> Via {
    match port {
        None => agent.via(),
        Some(port) => agent
            .via_at(SocketAddr::new(agent.addr.ip(), port))
            .with_branch(SipStr::owned(&agent.branch()))
            .requesting_rport(),
    }
}
