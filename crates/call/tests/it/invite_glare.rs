//! RFC 3261 §14.2 — the two INVITEs of the sender's or this side's own that
//! make a newcomer INVITE glare beside the relayed ones: an INVITE this side
//! sent on the dialog with no 2xx taken (491), and the sender's
//! dialog-creating INVITE still without a final when the newcomer names one
//! of its early dialogs (500). A relayed INVITE or UPDATE of the sender's is
//! found by the dialog it was sent on, whatever dialog its relay is on. An
//! UPDATE offer relayed either way holds the dialog against this side's own
//! (RFC 3264 §4); one of this side's own that waits to leave there, and an offer
//! relayed there for one party, hold it against another's.

use crate::common::representative_call;
use call::helpers::*;
use call::model::*;

const A_TAG: &str = "b2bua-to-tag-aleg-9876";
const ALICE_TAG: &str = "alice-from-tag-001";

fn a_id() -> DialogId {
    DialogId { our_tag: A_TAG.into(), peer_tag: ALICE_TAG.into() }
}

/// The fixture call with no INVITE relay or un-ACKed 2xx left on any dialog.
fn quiet_call() -> Call {
    let mut call = representative_call();
    let legs = std::iter::once(&mut call.a_leg).chain(call.b_legs.iter_mut());
    for leg in legs {
        for d in leg.dialogs.iter_mut() {
            d.requests.clear();
            d.sent_invite = None;
            d.answered_invite = None;
        }
    }
    call
}

#[test]
fn an_invite_this_side_sent_with_no_2xx_taken_keeps_the_dialog_open() {
    let mut d = quiet_call().a_leg.dialogs.by_tags(A_TAG, ALICE_TAG).expect("a dialog").clone();
    assert!(!invite_transaction_open(&d), "a quiet dialog is free");
    d.sent_invite = Some(RequestRecord {
        origin: RequestOrigin::Own,
        sent: Some(SentRequest {
            branch: "z9hG4bK-own-reinvite".into(),
            image: Vec::new(),
            destination: HostPort { host: "caller.invalid".into(), port: 5060 },
        }),
        ..RequestRecord::relayed("INVITE", 7, 0)
    });
    assert!(invite_transaction_open(&d), "this side's INVITE awaits its final");
    sent_exchange_mut(&mut d).expect("an INVITE's record").ack_branch =
        Some("z9hG4bK-own-ack".into());
    assert!(!invite_transaction_open(&d), "its 2xx armed the ACK: the transaction is over");
}

#[test]
fn an_invite_on_the_early_dialog_of_an_unanswered_invite_meets_glare_as_unanswered() {
    let mut call = quiet_call();
    assert!(call.a_leg.outbound_invite().is_none(), "the caller's INVITE was received here");
    *call.a_leg.invite_final_sent_mut() = Some(200);
    assert!(!invite_glare(&call, "a", Some(&a_id())), "an answered caller is free");
    *call.a_leg.invite_final_sent_mut() = None;
    assert!(invite_glare(&call, "a", Some(&a_id())));
    assert!(sender_invite_unanswered(&call, "a", Some(&a_id())), "500, §14.2 first clause");
    assert!(!invite_glare(&call, "a", None), "a request naming no dialog is no newcomer");
}

/// `method`, which the caller sent on [`a_id`], relayed to the callee leg.
fn callers_relay(call: &Call, method: &str) -> RequestRecord {
    RequestRecord {
        source_call_id: call.a_leg.call_id.clone(),
        source_dialog: Some(Box::new(a_id())),
        ..RequestRecord::relayed(method, 7, 3)
    }
}

/// The caller's peer became another leg while her INVITE and her UPDATE await
/// their finals on the callee she sent them to: both are still hers, and
/// neither is the callee's or her new peer's.
#[test]
fn a_relay_is_its_senders_after_she_is_bridged_to_another_leg() {
    let mut call = quiet_call();
    let (invite, update) = (callers_relay(&call, "INVITE"), callers_relay(&call, "UPDATE"));
    let mut next = call.b_legs[0].clone();
    next.leg_id = "b-next".into();
    next.call_id = "next-call-id".into();
    let old = call.b_legs[0].leg_id.clone();
    let callee = call.b_legs[0].dialogs.confirmed_mut().expect("the callee's dialog");
    let callee_id = callee.id();
    callee.sent_invite = Some(invite);
    callee.requests.push(update);
    call.b_legs.push(next);
    merge_leg(&mut call, "a", "b-next");

    let pending = |leg: &str, id: &DialogId| {
        let id = Some(id);
        (sender_invite_unanswered(&call, leg, id), peer_update_pending(&call, leg, id))
    };
    assert_eq!(pending("a", &a_id()), (true, true), "both are the caller's");
    assert_eq!(pending(&old, &callee_id), (false, false), "the callee sent neither");
    assert_eq!(pending("b-next", &callee_id), (false, false), "nor did her new peer");
}

/// A relay CANCELled because its sender holds this side's final is no INVITE
/// of hers awaiting one.
#[test]
fn a_cancelled_relay_awaits_no_final_of_its_senders() {
    let mut call = quiet_call();
    let relay = RequestRecord { cancelled: true, ..callers_relay(&call, "INVITE") };
    call.b_legs[0].dialogs.confirmed_mut().expect("a dialog").sent_invite = Some(relay);
    assert!(!sender_invite_unanswered(&call, "a", Some(&a_id())));
}

/// The legs owing the final of an UPDATE offer open on the caller's dialog.
fn owing(call: &Call) -> Vec<&str> {
    relayed_update_offers(call, "a", &a_id()).iter().map(|(leg, _)| leg.leg_id.as_str()).collect()
}

/// An UPDATE offer is open on the caller's dialog whichever side sent it, and
/// the leg it was relayed to owes the final.
#[test]
fn an_update_offer_relayed_either_way_is_open_on_the_callers_dialog() {
    let mut call = quiet_call();
    assert!(owing(&call).is_empty(), "a quiet dialog has none");
    let callee_leg = call.b_legs[0].leg_id.clone();
    let hers = RequestRecord { offered: true, ..callers_relay(&call, "UPDATE") };
    call.b_legs[0].dialogs.confirmed_mut().expect("a dialog").requests.push(hers);
    assert_eq!(owing(&call), [callee_leg.as_str()], "hers, at the callee");

    call.b_legs[0].dialogs.confirmed_mut().expect("a dialog").requests.clear();
    let his = RequestRecord { offered: true, ..RequestRecord::relayed("UPDATE", 5, 2) };
    call.a_leg.dialogs.confirmed_mut().expect("her dialog").requests.push(his);
    assert_eq!(owing(&call), ["a"], "the callee's, at her");
}

/// An UPDATE carrying no description offers nothing, and another request holds
/// no offer of an UPDATE's.
#[test]
fn a_request_that_is_no_update_offer_opens_none() {
    let mut call = quiet_call();
    let bare = callers_relay(&call, "UPDATE");
    let info = RequestRecord { offered: true, ..callers_relay(&call, "INFO") };
    let callee = call.b_legs[0].dialogs.confirmed_mut().expect("a dialog");
    callee.requests.extend([bare, info]);
    assert!(owing(&call).is_empty());
}

/// A re-INVITE of this side's own waits for the caller's dialog: her peer's
/// INVITE, which would be relayed there, meets glare, and hers does not.
#[test]
fn an_own_reinvite_that_waits_is_glare_for_the_other_party_alone() {
    let mut quiet = quiet_call();
    *quiet.a_leg.invite_final_sent_mut() = Some(200);
    let callee = quiet.b_legs[0].leg_id.clone();
    let callee_id = quiet.b_legs[0].dialogs.confirmed().expect("a dialog").id();
    merge_leg(&mut quiet, "a", callee.clone());
    let glare = |call: &Call| {
        (invite_glare(call, &callee, Some(&callee_id)), invite_glare(call, "a", Some(&a_id())))
    };
    assert_eq!(glare(&quiet), (false, false), "nothing waits");

    let mut resync = quiet.clone();
    let pending_resync = Some(Box::default());
    resync.promote_pem = Some(PromotePemState { pending_resync, ..PromotePemState::default() });
    assert_eq!(glare(&resync), (true, false), "the promotion's resync");

    let mut realign = quiet.clone();
    realign.reroute.as_mut().expect("a reroute").pending_a_realign = Some(Box::default());
    assert_eq!(glare(&realign), (true, false), "the release reroute's a-realign");
}

/// An offer relayed onto the caller's dialog, in an UPDATE or a PRACK, is glare
/// there for an INVITE of any party but the one that made it.
#[test]
fn an_offer_relayed_for_one_party_is_glare_for_another() {
    let mut call = quiet_call();
    *call.a_leg.invite_final_sent_mut() = Some(200);
    let callee = call.b_legs[0].clone();
    let callee_id = callee.dialogs.confirmed().expect("a dialog").id();
    merge_leg(&mut call, "a", callee.leg_id.clone());
    let glare = |method: &str, offered: bool, call_id: &str, sender: &DialogId| {
        let mut call = call.clone();
        call.a_leg.dialogs.confirmed_mut().expect("her dialog").requests.push(RequestRecord {
            offered,
            source_call_id: call_id.into(),
            source_dialog: Some(Box::new(sender.clone())),
            ..RequestRecord::relayed(method, 5, 2)
        });
        invite_glare(&call, &callee.leg_id, Some(&callee_id))
    };
    let fork = DialogId { peer_tag: "another-fork".into(), ..callee_id.clone() };
    for method in ["UPDATE", "PRACK"] {
        assert!(glare(method, true, &callee.call_id, &fork), "another fork's {method} offer");
        assert!(glare(method, true, "another-leg", &callee_id), "another leg's {method} offer");
        assert!(!glare(method, true, &callee.call_id, &callee_id), "the callee's own {method}");
        assert!(!glare(method, false, &callee.call_id, &fork), "a {method} offering nothing");
    }
}
