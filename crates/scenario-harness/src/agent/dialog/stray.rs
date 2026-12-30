//! A request naming no dialog or transaction its receiver holds, sent beside a
//! [`Dialog`]: an unknown Call-ID, an unknown To tag on a live Call-ID, the
//! dialog itself once it ended, or its Call-ID reused under new tags. The
//! receiver owes it the 481 of RFC 3261 §12.2.2 and nothing else: no dialog,
//! no call, no effect on the dialog it resembles.

use rfc_rules::RuleId;
use sip_message::generators::{generate_in_dialog_request, GenerateInDialogRequestOpts};
use sip_message::generators::{InDialogMethod, StackDialog};
use sip_message::header::{CSeq, Event, HeaderValue, RAck, SubscriptionState};
use sip_message::{Method, SipMessage, SipRequest, SipStr};

use super::super::addressing::{next_hop, uri_to_addr};
use super::super::step::StepError;
use super::super::ua::media_type;
use super::Dialog;

/// The method of a stray request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrayMethod {
    Bye,
    Cancel,
    Prack,
    Notify,
    Ack,
}

impl StrayMethod {
    /// Every stray method.
    pub const ALL: [StrayMethod; 5] = [
        StrayMethod::Bye,
        StrayMethod::Cancel,
        StrayMethod::Prack,
        StrayMethod::Notify,
        StrayMethod::Ack,
    ];

    /// The method's name.
    pub fn as_str(self) -> &'static str {
        match self {
            StrayMethod::Bye => "BYE",
            StrayMethod::Cancel => "CANCEL",
            StrayMethod::Prack => "PRACK",
            StrayMethod::Notify => "NOTIFY",
            StrayMethod::Ack => "ACK",
        }
    }

    /// The final a receiver holding nothing the stray names owes it: 481 to a
    /// BYE (RFC 3261 §15.1.2), a CANCEL (§9.2), a PRACK (RFC 3262 §3) and a
    /// NOTIFY (RFC 6665 §4.1.3); `None` to an ACK, which nothing answers.
    pub fn owed(self) -> Option<u16> {
        match self {
            StrayMethod::Ack => None,
            _ => Some(481),
        }
    }

    /// The rules a stray of this method breaks by being one: tags naming no
    /// dialog (RFC 3261 §12.2.1.1); a CSeq continuing no dialog's run
    /// (§12.2.1.1), ACK and CANCEL aside; a NOTIFY's To tag naming no dialog
    /// (§8.1.1.2, the one dialog-initiating method among them); an ACK
    /// answering no INVITE (§13.2.2.4), a CANCEL whose branch no INVITE
    /// carried (§9.1), a PRACK naming none (RFC 3262 §7.2).
    pub fn broken_rules(self) -> &'static [RuleId] {
        const TAGS: RuleId = RuleId::MidDialogTags;
        const CSEQ: RuleId = RuleId::CseqInDialogOrder;
        match self {
            StrayMethod::Bye => &[TAGS, CSEQ],
            StrayMethod::Notify => &[TAGS, CSEQ, RuleId::NoToTagOnInitialRequest],
            StrayMethod::Ack => &[TAGS, RuleId::AckCseqMatchesInvite],
            StrayMethod::Cancel => &[TAGS, RuleId::CancelViaBranch],
            StrayMethod::Prack => &[TAGS, CSEQ, RuleId::RackWithoutKnownInvite],
        }
    }
}

/// What a stray names, read against the dialog it is sent beside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrayAim {
    /// A Call-ID and tags no element has seen, under a Request-URI naming the
    /// remote target's address alone and no Route (a sender holding no dialog
    /// holds no route set, RFC 3261 §12.2.1.1), sent to the dialog's next hop.
    UnknownCall,
    /// The live dialog's Call-ID, From tag and remote target, under a To tag
    /// its peer never gave.
    UnknownDialog,
    /// The live dialog's Call-ID, From tag and remote target under no To tag,
    /// as a CANCEL of its INVITE carries one (RFC 3261 §9.1), on a branch no
    /// INVITE carried.
    Untagged,
    /// The dialog itself after it ended: its Call-ID, tags and remote target.
    EndedDialog,
    /// The ended dialog's Call-ID and remote target under tags it never had.
    ReusedCallId,
}

impl StrayAim {
    /// The aim's label in a draw.
    pub fn label(self) -> &'static str {
        match self {
            StrayAim::UnknownCall => "unknown-call",
            StrayAim::UnknownDialog => "unknown-dialog",
            StrayAim::Untagged => "untagged",
            StrayAim::EndedDialog => "ended-dialog",
            StrayAim::ReusedCallId => "reused-call-id",
        }
    }

    /// Whether the stray waits for its dialog to end.
    pub fn after_the_end(self) -> bool {
        matches!(self, StrayAim::EndedDialog | StrayAim::ReusedCallId)
    }
}

/// The `RAck` of a stray PRACK: an `RSeq` at the top of the range RFC 3262
/// §7.1 draws an initial one from, which no provisional of a call reaches.
const STRAY_RACK: &str = "2147483647 1 INVITE";

impl Dialog {
    /// Send a stray `method` aimed by `aim` beside this dialog, plain (no
    /// decoration) and outside the dialog's own bookkeeping: its CSeq is the
    /// dialog's next, which the dialog's own next request still takes (RFC
    /// 3261 §12.2.1.1). A request other than ACK rides the transaction ladder
    /// until its final (§17.1.2.2). Returns the request sent.
    pub async fn try_send_stray(
        &self,
        method: StrayMethod,
        aim: StrayAim,
    ) -> Result<SipRequest, StepError> {
        let agent = &self.agent;
        let dst = next_hop(&self.dialog, self.fallback_addr, &*agent.ep);
        let view = stray_view(&self.dialog, aim, agent.tag(), agent.tag(), || {
            agent.ids.call_id(&agent.name, agent.addr.ip())
        });
        let cseq = self.dialog.local_cseq + 1;
        let shaped = match method {
            StrayMethod::Prack => InDialogMethod::Prack,
            StrayMethod::Notify => InDialogMethod::Notify,
            StrayMethod::Bye | StrayMethod::Cancel | StrayMethod::Ack => InDialogMethod::Bye,
        };
        let mut opts = GenerateInDialogRequestOpts {
            via: Some(agent.via()),
            contact: Some(agent.contact()),
            cseq: Some(cseq),
            ..Default::default()
        };
        match method {
            StrayMethod::Prack => {
                opts.rack = Some(RAck::parse(&SipStr::from_static(STRAY_RACK)).map_err(built)?);
            }
            StrayMethod::Notify => {
                opts.event = Some(Event::parse(&SipStr::from_static("refer")).map_err(built)?);
                opts.subscription_state = Some(
                    SubscriptionState::parse(&SipStr::from_static("terminated;reason=noresource"))
                        .map_err(built)?,
                );
                opts.body = b"SIP/2.0 200 OK\r\n".to_vec();
                opts.content_type = Some(media_type("message/sipfrag"));
            }
            _ => {}
        }
        let mut req = generate_in_dialog_request(shaped, &view, &opts).map_err(built)?.request;
        if let Some(m) = match method {
            StrayMethod::Cancel => Some(Method::Cancel),
            StrayMethod::Ack => Some(Method::Ack),
            _ => None,
        } {
            req = req
                .thaw()
                .with_method(m.clone())
                .set(CSeq::new(cseq, m))
                .freeze()
                .map_err(built)?;
        }
        let wire = sip_message::serialize(&SipMessage::Request(req.clone()));
        agent.send_bytes(&wire, dst).await?;
        Ok(req)
    }
}

/// The dialog a stray aimed by `aim` states: `dialog` under the fresh tags
/// and Call-ID the aim asks for; an unknown call's remote target names the
/// dialog's remote target address alone, its route set dropped.
fn stray_view(
    dialog: &StackDialog,
    aim: StrayAim,
    from_tag: String,
    to_tag: String,
    call_id: impl FnOnce() -> String,
) -> StackDialog {
    let mut view = dialog.clone();
    match aim {
        StrayAim::UnknownCall => {
            view.call_id = call_id();
            view.local_tag = from_tag;
            view.remote_tag = to_tag;
            if let Some(target) = uri_to_addr(&dialog.remote_target) {
                view.remote_target = format!("sip:{target}");
            }
            view.route_set.clear();
        }
        StrayAim::UnknownDialog => view.remote_tag = to_tag,
        StrayAim::Untagged => view.remote_tag = String::new(),
        StrayAim::EndedDialog => {}
        StrayAim::ReusedCallId => {
            view.local_tag = from_tag;
            view.remote_tag = to_tag;
        }
    }
    view
}

/// A stray the generator refused, as the step error it surfaces.
fn built(e: impl std::fmt::Display) -> StepError {
    StepError::UnexpectedKind { who: "stray".to_string(), detail: format!("unbuilt stray: {e}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routed() -> StackDialog {
        StackDialog {
            call_id: "c1@example.com".to_string(),
            local_tag: "a1".to_string(),
            remote_tag: "b1".to_string(),
            local_uri: "sip:alice@example.com".to_string(),
            remote_uri: "sip:bob@example.com".to_string(),
            remote_target: "sip:bob@192.0.2.20:5070;ob".to_string(),
            local_cseq: 3,
            route_set: vec!["<sip:192.0.2.1:5060;lr;sig=x>".to_string()],
        }
    }

    /// An unknown call names no route set, only the remote target's address,
    /// under the fresh Call-ID and tags: the proxy's Route signed for the
    /// dialog's own Call-ID never rides it (RFC 3261 §12.2.1.1).
    #[test]
    fn an_unknown_call_carries_no_route_set() {
        let d = routed();
        let view = stray_view(&d, StrayAim::UnknownCall, "f".into(), "t".into(), || "c2".into());
        assert!(view.route_set.is_empty(), "{:?}", view.route_set);
        assert_eq!(view.remote_target, "sip:192.0.2.20:5070");
        assert_eq!((view.call_id.as_str(), view.local_tag.as_str()), ("c2", "f"));
        assert_eq!(view.remote_tag, "t");
    }

    /// Every aim on the dialog's own Call-ID keeps its route set.
    #[test]
    fn an_aim_on_the_dialogs_call_id_keeps_its_route_set() {
        let d = routed();
        for aim in [
            StrayAim::UnknownDialog,
            StrayAim::Untagged,
            StrayAim::EndedDialog,
            StrayAim::ReusedCallId,
        ] {
            let view = stray_view(&d, aim, "f".into(), "t".into(), || "c2".into());
            assert_eq!(view.route_set, d.route_set, "{aim:?}");
            assert_eq!(view.call_id, d.call_id, "{aim:?}");
        }
    }

    /// An untagged stray keeps the live dialog's Call-ID and From tag and
    /// states no To tag.
    #[test]
    fn an_untagged_stray_states_no_to_tag() {
        let d = routed();
        let view = stray_view(&d, StrayAim::Untagged, "f".into(), "t".into(), || "c2".into());
        assert_eq!((view.call_id.as_str(), view.local_tag.as_str()), ("c1@example.com", "a1"));
        assert!(view.remote_tag.is_empty(), "{:?}", view.remote_tag);
    }
}
