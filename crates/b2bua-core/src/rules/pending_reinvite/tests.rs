//! What answers this stack's own re-INVITE on A's dialog
//! ([`answers_own_reinvite`]): one case per response that does not, beside the
//! two that do.

use b2bua_sdk::event::CallEvent;
use call::helpers::{RecordHolder, Resolved};
use call::{Call, Dialog, DialogState, LegState, RequestRecord};
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::header::CSeq;
use sip_message::{Method, SipMessage};

use super::answers_own_reinvite;
use crate::config::B2buaConfig;
use crate::rule_fixture::{context, Varied};
use crate::test_call;

/// The CSeq of the re-INVITE under test on A's dialog.
const REINVITE: i64 = 4;

/// A re-INVITE this stack sent A on its own account.
fn own(cseq: i64) -> RequestRecord {
    let destination = call::HostPort { host: "192.0.2.10".into(), port: 5060 };
    let sent = call::SentRequest { branch: "z9hG4bK-own".into(), image: vec![], destination };
    RequestRecord::own("INVITE", cseq, sent, 32_000, call::DialogUsage::Session)
}

/// Whether A's `status` to the INVITE numbered `cseq` answers this stack's own
/// re-INVITE, `answered` the record it settles and her dialog as `holding`
/// leaves it.
fn answers(
    status: u16,
    cseq: i64,
    answered: Option<RequestRecord>,
    holding: impl FnOnce(&mut Dialog),
) -> bool {
    let config = B2buaConfig::default();
    let invite = test_call::invite("own-reinvite");
    let mut ids = test_call::turn(1).ids;
    let mut call: Call =
        crate::initial_invite::build_initial_call(&invite, test_call::src(), &config, &mut ids, 0);
    let mut dialog = Dialog::new("ours", "alicetag", DialogState::Confirmed, REINVITE);
    holding(&mut dialog);
    let id = dialog.id();
    *call.a_leg.invite_final_sent_mut() = Some(200);
    call.a_leg.dialogs = vec![dialog].into();
    call::testkit::stage_leg(&mut call.a_leg, LegState::Confirmed);

    let number = u32::try_from(cseq).expect("a CSeq");
    let numbered = invite.thaw().set(CSeq::new(number, Method::Invite)).freeze();
    let numbered = numbered.expect("the re-INVITE is complete");
    let response = generate_response(&numbered, status, "Final", &GenerateResponseOpts::default());
    let response = SipMessage::Response(response.expect("her final"));
    let event = CallEvent::sip(response, test_call::src());
    let record = answered.map(|r| Box::new((RecordHolder::Dialog(id.clone()), r)));
    let resolved = Resolved { dialog: Some(id), record, ..Resolved::default() };
    answers_own_reinvite(&context(&call, &event, "a", &config).resolving(&resolved))
}

#[test]
fn her_2xx_to_the_last_invite_answers_it() {
    assert!(answers(200, REINVITE, Some(own(REINVITE)), |d| d.sent_invite = Some(own(REINVITE))));
}

#[test]
fn the_refusal_that_closed_it_answers_it() {
    assert!(answers(488, REINVITE, Some(own(REINVITE)), |d| d.untaken_invite = Some(REINVITE)));
}

#[test]
fn a_copy_of_her_2xx_to_a_relayed_invite_answers_none() {
    let relayed = RequestRecord::relayed("INVITE", REINVITE, 1);
    assert!(!answers(200, REINVITE, None, |d| d.sent_invite = Some(relayed)));
}

#[test]
fn a_copy_of_an_earlier_2xx_answers_none() {
    assert!(!answers(200, REINVITE - 1, None, |d| d.sent_invite = Some(own(REINVITE))));
}

#[test]
fn her_refusal_of_a_relayed_invite_answers_none() {
    let relayed = RequestRecord::relayed("INVITE", REINVITE, 1);
    assert!(!answers(488, REINVITE, Some(relayed), |d| d.untaken_invite = Some(REINVITE)));
}

#[test]
fn a_refusal_of_an_earlier_invite_answers_none() {
    assert!(!answers(488, REINVITE - 1, None, |d| d.untaken_invite = Some(REINVITE)));
}

#[test]
fn a_copy_of_a_refusal_while_the_next_invite_is_in_progress_answers_none() {
    assert!(!answers(488, REINVITE - 1, None, |d| {
        d.untaken_invite = Some(REINVITE - 1);
        d.sent_invite = Some(own(REINVITE));
    }));
}
