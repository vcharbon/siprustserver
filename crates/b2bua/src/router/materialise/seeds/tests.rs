use std::net::SocketAddr;

use super::*;
use call::{Dialog, DialogState, HostPort, LegKind, LegState, OutboundInvite, RemoteInfo};
use sip_message::generators::{
    generate_out_of_dialog_request, GenerateOutOfDialogRequestOpts, OutOfDialogMethod,
};
use sip_message::header::{self, Uri};
use sip_message::SipHeader;

use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;

mod stored_image;

const A_BRANCH: &str = "z9hG4bK-alice";
const B_BRANCH: &str = "z9hG4bK-b1";
const REINVITE_BRANCH: &str = "z9hG4bK-b1-reinvite";
const RELAYED_BRANCH: &str = "z9hG4bK-proxy-reinvite";

fn uri(text: &str) -> Uri {
    Uri::parse(&SipStr::owned(text)).expect("readable URI")
}

/// The caller's INVITE as the a-leg snapshot records it.
fn a_invite() -> SipRequest {
    generate_out_of_dialog_request(
        OutOfDialogMethod::Invite,
        &GenerateOutOfDialogRequestOpts {
            request_uri: Some(uri("sip:bob@10.0.0.9:5080")),
            call_id: "acid@alice".into(),
            from: Some(
                header::From::from_uri(uri("sip:alice@10.0.0.1"))
                    .with_tag(SipStr::from_static("atag")),
            ),
            to: Some(header::To::from_uri(uri("sip:bob@10.0.0.9"))),
            cseq: 1,
            via: Some(Via::udp("10.0.0.1", 5060).with_branch(SipStr::from_static(A_BRANCH))),
            contact: Some(header::Contact::from_uri(uri("sip:alice@10.0.0.1:5060"))),
            max_forwards: Some(70),
            body: Vec::new(),
            content_type: None,
            extra_headers: vec![],
        },
    )
    .expect("the caller's INVITE")
}

/// A b-leg INVITE as it left on `branch` with CSeq `cseq`, stamped with this
/// call's `cr` / `lg`.
fn b_handle(branch: &str, cseq: u32) -> call::SentRequest {
    let invite = generate_out_of_dialog_request(
        OutOfDialogMethod::Invite,
        &GenerateOutOfDialogRequestOpts {
            request_uri: Some(uri("sip:bob@10.0.0.2:5070")),
            call_id: "bcid@x".into(),
            from: Some(
                header::From::from_uri(uri("sip:svc@10.0.0.9"))
                    .with_tag(SipStr::from_static("svc")),
            ),
            to: Some(header::To::from_uri(uri("sip:bob@10.0.0.2"))),
            cseq,
            via: Some(
                Via::udp("10.0.0.9", 5080)
                    .with_branch(SipStr::owned(branch))
                    .with_param(
                        SipStr::from_static("cr"),
                        header::ParamValue::Token(SipStr::from_static("w0%7Cacid%40alice%7Catag")),
                    )
                    .with_param(
                        SipStr::from_static("lg"),
                        header::ParamValue::Token(SipStr::from_static("b-1")),
                    ),
            ),
            contact: Some(header::Contact::from_uri(uri("sip:svc@10.0.0.9:5080"))),
            max_forwards: Some(70),
            body: Vec::new(),
            content_type: None,
            extra_headers: vec![],
        },
    )
    .expect("a b-leg INVITE");
    call::SentRequest {
        branch: branch.into(),
        image: invite.image().to_vec(),
        destination: HostPort { host: "10.0.0.2".into(), port: 5070 },
    }
}

/// This stack's own re-INVITE numbered `cseq`, sent as `sent`.
fn own_reinvite(cseq: i64, sent: call::SentRequest) -> RequestRecord {
    call::testkit::own_invite(cseq, Some(sent))
}

/// The b-leg in `state`: a Trying leg holds no dialog, an Early one the
/// fork that rang, a Confirmed one the dialog its 2xx confirmed.
fn b_leg(state: LegState, handle: Option<call::SentRequest>) -> Leg {
    let mut leg = Leg {
        leg_id: "b-1".into(),
        call_id: "bcid@x".into(),
        source: RemoteInfo { address: "10.0.0.2".into(), port: 5070 },
        dialogs: Default::default(),
        local_uri: Some("sip:svc@10.0.0.9".into()),
        remote_uri: Some("sip:bob@10.0.0.2".into()),
        contact: "sip:b2bua@127.0.0.1:5060".into(),
        invite_request_uri: Some("sip:bob@10.0.0.2:5070".into()),
        invite: Some(RequestRecord::dialled(1, handle.clone(), OutboundInvite::new("svc", 0))),
        own_tag: None,
        ext: None,
        kind: Some(LegKind::Destination),
        adopted: None,
        attempt: None,
        ring: call::Ring::Silent,
        in_session_timer: None,
        messages: Default::default(),
        sdp_session: Default::default(),
        sdp_facts: Default::default(),
        home: None,
    };
    let dialog_state = match state {
        LegState::Confirmed => DialogState::Confirmed,
        LegState::Early => DialogState::Early,
        LegState::Trying => return leg,
        LegState::Terminated => {
            call::testkit::stage_leg(&mut leg, state);
            return leg;
        }
    };
    let mut dialog = Dialog::new("svc", "btag", dialog_state, 1);
    dialog.remote_target = "sip:bob@10.0.0.2:5070".into();
    dialog.sent_invite = handle.map(|_| {
        let mut record = RequestRecord::dialled_on_dialog(1);
        if let Some(x) = record.invite.as_mut() {
            x.ack_branch = (state == LegState::Confirmed).then(|| "z9hG4bK-ack".to_string());
        }
        record
    });
    leg.dialogs.insert(dialog);
    if state == LegState::Confirmed {
        call::testkit::stage_leg(&mut leg, state);
    }
    leg
}

/// The caller's relayed re-INVITE, pending on the b-leg dialog under
/// outbound CSeq `outbound_cseq`.
fn relayed_reinvite(outbound_cseq: i64, cancelled: bool) -> RequestRecord {
    RequestRecord {
        method: "INVITE".into(),
        outbound_cseq,
        inbound_cseq: 2,
        source_vias: vec![
            format!("SIP/2.0/UDP 10.0.0.5:5080;branch={RELAYED_BRANCH}"),
            format!("SIP/2.0/UDP 10.0.0.1:5060;branch={A_BRANCH}-2"),
        ],
        source_call_id: "acid@alice".into(),
        source_from: "<sip:alice@10.0.0.1>;tag=atag".into(),
        source_to: "<sip:bob@10.0.0.9>;tag=svca".into(),
        origin: Default::default(),
        usage: Default::default(),
        sent: None,
        deadline_ms: None,
        cancelled,
        cancel_relayed: false,
        cancel_image: None,
        offered_100rel: false,
        offered: false,
        offer_crossed: None,
        source_timestamp: None,
        relayed_by: Default::default(),
        author: None,
        resend_barred: false,
        invite: Some(Default::default()),
    }
}

fn call_with(a_state: LegState, b: Leg) -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut call = build_initial_call(
        &a_invite(),
        "10.0.0.1:5060".parse().unwrap(),
        &config,
        &mut sip_ids::TurnIds::fixed(1),
        0,
    );
    *call.a_leg.invite_final_sent_mut() = match a_state {
        LegState::Trying | LegState::Early => None,
        LegState::Confirmed => Some(200),
        LegState::Terminated => Some(487),
    };
    call::helpers::add_b_leg(&mut call, b);
    call.active_peer = Some(call::ActivePeer { leg_a: "a".into(), leg_b: "b-1".into() });
    call
}

/// The a-leg dialog the first provisional to the caller pinned under `tag`.
fn ring_a_leg(call: &mut Call, tag: &str) {
    let mut dialog = Dialog::new(tag, "atag", DialogState::Early, 1);
    dialog.remote_target = "sip:alice@10.0.0.1:5060".into();
    call.a_leg.dialogs.insert(dialog);
    call.a_leg.own_tag = Some(tag.into());
}

/// The b-leg's confirmed dialog, to update.
fn confirmed(leg: &mut Leg) -> &mut Dialog {
    leg.dialogs.confirmed_mut().expect("the confirmed dialog")
}

/// The branches of the server seeds still awaiting their final.
fn server_branches(seeds: &[TxnSeed]) -> Vec<String> {
    seeds
        .iter()
        .filter_map(|s| match s {
            TxnSeed::ServerInvite { request, .. } => {
                Some(request.top_via().branch().unwrap_or_default().to_string())
            }
            _ => None,
        })
        .collect()
}

/// The branches of the server seeds Accepted on a retained 2xx.
fn accepted_branches(seeds: &[TxnSeed]) -> Vec<String> {
    seeds
        .iter()
        .filter_map(|s| match s {
            TxnSeed::ServerAccepted { response, .. } => {
                Some(response.top_via().branch().unwrap_or_default().to_string())
            }
            _ => None,
        })
        .collect()
}

/// The identity a server seed is matched and answered on: Call-ID,
/// From-tag, To-tag, leg.
fn server_identity(seed: &TxnSeed) -> Option<(&str, &str, Option<&str>, Option<&str>)> {
    match seed {
        TxnSeed::ServerInvite { request, to_tag, leg_id, .. } => Some((
            request.call_id().as_str(),
            request.from().tag().unwrap_or_default(),
            to_tag.as_deref(),
            leg_id.as_deref(),
        )),
        _ => None,
    }
}

fn client_branches(seeds: &[TxnSeed]) -> Vec<String> {
    seeds
        .iter()
        .filter_map(|s| match s {
            TxnSeed::ClientInvite { invite, .. } => {
                Some(invite.top_via().branch().unwrap_or_default().to_string())
            }
            _ => None,
        })
        .collect()
}

/// A ringing call: the a-leg INVITE is seeded whole as a server INVITE under
/// the To-tag the 180 pinned, and the b-leg INVITE once as a client INVITE,
/// though the handle sits on the leg and on its dialog. The a-leg branch names
/// the caller's unanswered INVITE, so a copy of it is re-offered; the b-leg
/// branch names no server INVITE.
#[test]
fn a_ringing_call_seeds_the_a_leg_server_invite_and_the_b_leg_client_invite_once() {
    let mut call = call_with(LegState::Early, b_leg(LegState::Early, Some(b_handle(B_BRANCH, 1))));
    ring_a_leg(&mut call, "svca");
    assert!(names_unanswered_caller_invite(&call, A_BRANCH), "the caller's unanswered INVITE");
    assert!(names_server_branch(&call, A_BRANCH), "a copy of the caller's INVITE is re-offered");
    assert!(!names_unanswered_caller_invite(&call, B_BRANCH));
    assert!(!names_server_branch(&call, B_BRANCH));
    let seeds = seeds_for(&call, 0);
    assert_eq!(seeds.len(), 2, "{seeds:?}");
    assert_eq!(server_branches(&seeds), vec![A_BRANCH.to_string()]);
    assert_eq!(client_branches(&seeds), vec![B_BRANCH.to_string()]);
    assert_eq!(
        server_identity(&seeds[0]),
        Some(("acid@alice", "atag", Some("svca"), Some("a"))),
        "the a-leg seed first"
    );
    let TxnSeed::ClientInvite { dest, .. } = &seeds[1] else { panic!("the b-leg seed second") };
    assert_eq!(
        *dest,
        "10.0.0.2:5070".parse::<SocketAddr>().unwrap(),
        "the handle's wire destination"
    );
}

/// A call still `Trying` in its record — nothing above a 100 recorded toward
/// the caller — seeds the a-leg INVITE under the tag the call derives for
/// her: what a provisional an earlier owner showed carried (ADR-0055 §4).
#[test]
fn an_unrung_a_leg_seeds_the_derived_caller_tag() {
    let call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(b_handle(B_BRANCH, 1))));
    let seeds = seeds_for(&call, 0);
    let own = b2bua_core::caller_tags::own(&call);
    assert_eq!(
        server_identity(&seeds[0]),
        Some(("acid@alice", "atag", Some(own.as_str()), Some("a")))
    );
}

/// An established call names no in-flight INVITE: the answered handles stay
/// on the record for the ACK, and seed nothing.
#[test]
fn an_established_call_seeds_nothing() {
    let call =
        call_with(LegState::Confirmed, b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1))));
    assert!(seeds_for(&call, 0).is_empty());
}

/// A relayed re-INVITE in flight seeds both halves of the round: the
/// caller's INVITE as a server seed on the proxy's branch, rebuilt from the
/// snapshot as far as a response reads it, and the re-INVITE toward the
/// callee as a client seed.
#[test]
fn a_relayed_reinvite_in_flight_seeds_both_halves_of_the_round() {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    let mut pending = relayed_reinvite(2, false);
    pending.inbound_cseq = 7;
    pending.source_timestamp = Some("54.2".into());
    pending.sent = Some(b_handle(REINVITE_BRANCH, 2));
    confirmed(&mut leg).sent_invite = Some(pending);
    let call = call_with(LegState::Confirmed, leg);
    let seeds = seeds_for(&call, 0);
    assert_eq!(server_branches(&seeds), vec![RELAYED_BRANCH.to_string()]);
    let request = seeds
        .iter()
        .find_map(|s| match s {
            TxnSeed::ServerInvite { request, .. } => Some(request),
            _ => None,
        })
        .expect("the server seed");
    assert_eq!(request.method(), "INVITE");
    assert_eq!(request.cseq().seq(), 7, "the originator's own CSeq");
    assert_eq!(
        request.raw(header::HeaderName::Via).collect::<Vec<_>>(),
        [
            format!("SIP/2.0/UDP 10.0.0.5:5080;branch={RELAYED_BRANCH}"),
            format!("SIP/2.0/UDP 10.0.0.1:5060;branch={A_BRANCH}-2"),
        ],
        "the Via stack it arrived with, in order"
    );
    assert_eq!(request.raw(header::HeaderName::Timestamp).collect::<Vec<_>>(), ["54.2"]);
    assert_eq!(request.request_uri().to_string(), "sip:bob@10.0.0.9", "the To URI");
    assert_eq!(client_branches(&seeds), vec![REINVITE_BRANCH.to_string()]);
    let server = seeds.iter().find_map(server_identity);
    assert_eq!(
        server,
        Some(("acid@alice", "atag", Some("svca"), Some("a"))),
        "the originator's identity, its To-tag and leg"
    );
    assert!(
        names_server_branch(&call, RELAYED_BRANCH),
        "the relayed INVITE's branch is a server seed"
    );
    assert!(!names_server_branch(&call, REINVITE_BRANCH), "the client half is no server seed");
    assert!(!names_server_branch(&call, A_BRANCH), "an answered a-leg names no server INVITE");
    assert!(!names_unanswered_caller_invite(&call, A_BRANCH), "the caller's INVITE is answered");
}

/// A re-INVITE this stack originated itself (no relayed snapshot) is in
/// flight until its final: seeded as a client INVITE so its late final is
/// ACKed and bounded here. Once a 2xx is taken — the ACK still owed — or a
/// non-2xx final closed the round on the record, or its Timer B ended it
/// (RFC 3261 §17.1.1.2), nothing is in flight.
#[test]
fn a_self_originated_reinvite_in_flight_seeds_its_client_invite() {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    confirmed(&mut leg).sent_invite = Some(own_reinvite(2, b_handle(REINVITE_BRANCH, 2)));
    let open = call_with(LegState::Confirmed, leg.clone());
    let seeds = seeds_for(&open, 0);
    assert!(server_branches(&seeds).is_empty(), "nothing was relayed, so no server seed");
    assert_eq!(client_branches(&seeds), vec![REINVITE_BRANCH.to_string()]);

    let mut answered = leg.clone();
    call::helpers::sent_exchange_mut(confirmed(&mut answered))
        .expect("its record")
        .awaited_ack_cseq = Some(2);
    assert!(
        seeds_for(&call_with(LegState::Confirmed, answered), 0).is_empty(),
        "a 2xx taken closes the round"
    );

    let mut rejected = open;
    call::helpers::close_rejected_invite_round(&mut rejected, "b-1", REINVITE_BRANCH);
    assert!(seeds_for(&rejected, 0).is_empty(), "a non-2xx final closed the round on the record");

    let mut ended = call_with(LegState::Confirmed, leg);
    let id = ended.b_legs[0].dialogs.confirmed().expect("the confirmed dialog").id();
    call::helpers::end_invite_at_timer_b(&mut ended, "b-1", &id);
    assert!(seeds_for(&ended, 0).is_empty(), "Timer B ended the client transaction");
}

/// A re-INVITE opened on a dialog whose 2xx before it drew an ACK carries
/// that ACK: its seed sends it ahead of the re-sent INVITE (RFC 3261 §14.1).
#[test]
fn a_reinvite_seed_carries_the_ack_of_the_2xx_before_it() {
    let leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    let mut call = call_with(LegState::Confirmed, leg);
    let ack = b"ACK sip:bob@10.0.0.9 SIP/2.0\r\nMax-Forwards: 70\r\n\r\n".to_vec();
    let retained = call::RetainedEmission::on_trigger(
        ack.clone(),
        ("10.0.0.9".to_string(), 5060),
        call::Repeated::request("ACK"),
    );
    call::helpers::retain_emitted_ack(&mut call, "b-1", retained, 1);
    call::helpers::retain_ack_branch(&mut call, "b-1", "z9hG4bKack-1", 1);
    let id = call.b_legs[0].dialogs.confirmed().expect("the confirmed dialog").id();
    let reinvite = own_reinvite(2, b_handle(REINVITE_BRANCH, 2));
    call::helpers::open_sent_invite(&mut call, "b-1", &id, reinvite);
    let ahead = seeds_for(&call, 0).into_iter().find_map(|s| match s {
        TxnSeed::ClientInvite { ack_ahead, .. } => ack_ahead,
        _ => None,
    });
    let dest: SocketAddr = "10.0.0.9:5060".parse().expect("an address");
    assert_eq!(ahead, Some((ack, dest)), "the ACK of the 2xx before the re-INVITE, as it left");
}

/// The caller's INVITE answered non-2xx seeds Completed on the final the
/// record keeps, toward where it left; with no final kept, nothing.
#[test]
fn a_rejected_a_leg_seeds_its_kept_final() {
    let leg = b_leg(LegState::Terminated, Some(b_handle(B_BRANCH, 1)));
    let mut call = call_with(LegState::Terminated, leg);
    *call.a_leg.invite_final_sent_mut() = Some(486);
    assert!(seeds_for(&call, 0).iter().all(|s| !matches!(s, TxnSeed::ServerRejected { .. })));

    let final_486 = format!(
        "SIP/2.0 486 Busy Here\r\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch={A_BRANCH}\r\n\
         From: <sip:alice@10.0.0.1>;tag=atag\r\nTo: <sip:bob@10.0.0.9>;tag=own\r\n\
         Call-ID: acid@alice\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    );
    *call.a_leg.invite_rejection_mut() = Some(call::RetainedEmission::on_trigger(
        final_486.into_bytes(),
        ("10.0.0.1".to_string(), 5060),
        call::Repeated::response("INVITE", 486),
    ));
    let seeded = seeds_for(&call, 0).into_iter().find_map(|s| match s {
        TxnSeed::ServerRejected { response, dest, .. } => Some((response.status(), dest)),
        _ => None,
    });
    let dest: SocketAddr = "10.0.0.1:5060".parse().expect("an address");
    assert_eq!(seeded, Some((486, dest)));
}

/// A ringing caller's INVITE seeds the latest non-reliable provisional the
/// record holds as sent on it, so it leaves once at the seed; with none held,
/// the seed carries none.
#[test]
fn a_ringing_a_leg_seeds_the_provisional_it_holds() {
    let mut call = call_with(LegState::Early, b_leg(LegState::Early, Some(b_handle(B_BRANCH, 1))));
    ring_a_leg(&mut call, "svca");
    let seeded = |call: &Call| {
        seeds_for(call, 0).into_iter().find_map(|s| match s {
            TxnSeed::ServerInvite { provisional, .. } => Some(provisional.map(|r| r.status())),
            _ => None,
        })
    };
    assert_eq!(seeded(&call), Some(None), "no provisional held, none seeded");

    let ringing = format!(
        "SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch={A_BRANCH}\r\n\
         From: <sip:alice@10.0.0.1>;tag=atag\r\nTo: <sip:bob@10.0.0.9>;tag=svca\r\n\
         Call-ID: acid@alice\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
    );
    *call.a_leg.invite_provisional_mut() = Some(call::RetainedEmission::on_trigger(
        ringing.into_bytes(),
        ("10.0.0.1".to_string(), 5060),
        call::Repeated::response("INVITE", 180),
    ));
    assert_eq!(seeded(&call), Some(Some(180)), "the 180 rides the caller's seed");
}

/// The initial INVITE's handle is closed by nothing but the leg's state: a
/// non-2xx final on a still-early leg leaves it for the CANCEL path.
#[test]
fn closing_a_round_touches_only_a_confirmed_leg() {
    let mut call = call_with(LegState::Early, b_leg(LegState::Early, Some(b_handle(B_BRANCH, 1))));
    call::helpers::close_rejected_invite_round(&mut call, "b-1", B_BRANCH);
    let fork = call.b_legs[0].dialogs.by_tags("svc", "btag").expect("the fork that rang");
    assert!(fork.sent_invite.is_some());
}

/// A relayed re-INVITE already CANCELled has had its finals from the node
/// that held it: neither half is in flight.
#[test]
fn a_cancelled_relayed_reinvite_seeds_nothing() {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    let mut cancelled = relayed_reinvite(2, true);
    cancelled.sent = Some(b_handle(REINVITE_BRANCH, 2));
    confirmed(&mut leg).sent_invite = Some(cancelled);
    assert!(seeds_for(&call_with(LegState::Confirmed, leg), 0).is_empty());
}

/// A b-leg whose handle does not read seeds only what does.
#[test]
fn an_unreadable_handle_is_skipped() {
    let mut handle = b_handle(B_BRANCH, 1);
    handle.image = b"garbage".to_vec();
    let call = call_with(LegState::Early, b_leg(LegState::Trying, Some(handle)));
    let seeds = seeds_for(&call, 0);
    assert_eq!(server_branches(&seeds), vec![A_BRANCH.to_string()]);
    assert!(client_branches(&seeds).is_empty());
}

/// A 2xx `leg`'s confirmed dialog retains for a re-INVITE whose top Via
/// carries `branch`.
fn retain_reinvite_2xx(leg: &mut Leg, branch: &str) {
    let ok = format!(
        "SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.98>\r\n\
         Via: SIP/2.0/UDP 10.0.0.5:5080;branch={branch}\r\n\
         From: <sip:bob@10.0.0.2>;tag=btag\r\n\
         To: <sip:svc@10.0.0.9>;tag=svc\r\n\
         Call-ID: bcid@x\r\n\
         CSeq: 4 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let (emission, _) = call::RetainedEmission::paced(
        ok.into_bytes(),
        ("10.0.0.5".into(), 5080),
        sip_retransmit::Class::Final2xx,
        call::Repeated::response("INVITE", 200),
    );
    call::helpers::hold_answered_2xx(
        confirmed(leg),
        4,
        Unacked2xx { dialog_tag: "svc".into(), cseq: 4, emission },
    );
}

/// A re-INVITE whose 2xx the dialog retains awaiting its ACK seeds an
/// Accepted server INVITE on the 2xx's branch, attributed to the dialog's
/// leg; that branch is a server seed an in-dialog INVITE can be a copy of,
/// and the call has an INVITE transaction a live copy must serve: the 2xx's
/// retransmission ladder.
#[test]
fn a_retained_reinvite_2xx_seeds_an_accepted_server_invite() {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    retain_reinvite_2xx(&mut leg, RELAYED_BRANCH);
    let call = call_with(LegState::Confirmed, leg);
    let seeds = seeds_for(&call, 0);
    assert_eq!(accepted_branches(&seeds), vec![RELAYED_BRANCH.to_string()], "{seeds:?}");
    let leg_id = seeds.iter().find_map(|s| match s {
        TxnSeed::ServerAccepted { leg_id, .. } => leg_id.as_deref(),
        _ => None,
    });
    assert_eq!(leg_id, Some("b-1"), "the originator's leg holds the dialog");
    assert!(names_server_branch(&call, RELAYED_BRANCH), "a copy of its INVITE is re-offered");
    assert!(super::super::has_invite_to_serve(&call), "its 2xx awaits the ACK");
}

/// The b-leg client seed's `provisional` flag and the `Reason` lines of the
/// CANCEL it carries (`None`: no CANCEL).
fn client_cancel(seeds: &[TxnSeed]) -> (bool, Option<Vec<String>>) {
    seeds
        .iter()
        .find_map(|s| match s {
            TxnSeed::ClientInvite { provisional, cancel, .. } => Some((
                *provisional,
                cancel.as_ref().map(|c| {
                    assert_eq!(c.method(), "CANCEL");
                    c.raw(header::HeaderName::Reason).map(str::to_string).collect()
                }),
            )),
            _ => None,
        })
        .expect("a client seed")
}

/// A b-leg INVITE with no dialog on record drew no provisional the record
/// knows of: its seed opens `Trying`, so a CANCEL on it waits (RFC 3261 §9.1).
#[test]
fn a_b_leg_with_no_dialog_seeds_its_invite_with_no_provisional() {
    let call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(b_handle(B_BRANCH, 1))));
    assert_eq!(client_cancel(&seeds_for(&call, 0)), (false, None));
}

/// An early dialog is the record of a provisional.
#[test]
fn an_early_b_leg_seeds_its_invite_with_a_provisional() {
    let call = call_with(LegState::Early, b_leg(LegState::Early, Some(b_handle(B_BRANCH, 1))));
    assert_eq!(client_cancel(&seeds_for(&call, 0)), (true, None));
}

/// The CANCEL of `handle`'s INVITE stating `Reason: Q.850;cause=16`, as it
/// left.
fn cancel_image(handle: &call::SentRequest) -> Vec<u8> {
    let invite = parse_request(&handle.image, &ImageReads::default()).expect("the INVITE reads");
    let reason = SipHeader { name: "Reason".to_string().into(), value: "Q.850;cause=16".into() };
    let handle = InviteClientTransactionHandle { original_invite: invite };
    generate_cancel(&handle, &[reason]).expect("the CANCEL builds").image().to_vec()
}

/// A CANCEL the record says was sent rides the seed as it left, the `Reason`
/// it stated included, held until a provisional: with one on record the seed
/// opens as an INVITE that drew none, so the INVITE re-sent at the seed draws
/// the callee's latest provisional, which releases the CANCEL, or its final.
/// A record holding no image of it rebuilds it, stating nothing more.
#[test]
fn a_cancelled_b_leg_seeds_its_held_cancel_as_it_left() {
    let handle = b_handle(B_BRANCH, 1);
    let sent = cancel_image(&handle);
    let mut call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(handle.clone())));
    call::helpers::record_cancel_sent(&mut call, "b-1", Some(sent.clone()));
    assert_eq!(
        client_cancel(&seeds_for(&call, 0)),
        (false, Some(vec!["Q.850;cause=16".to_string()]))
    );

    let mut call = call_with(LegState::Early, b_leg(LegState::Early, Some(handle.clone())));
    call::helpers::record_cancel_sent(&mut call, "b-1", Some(sent));
    assert_eq!(
        client_cancel(&seeds_for(&call, 0)),
        (false, Some(vec!["Q.850;cause=16".to_string()]))
    );

    let mut call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(handle)));
    call::helpers::record_cancel_sent(&mut call, "b-1", None);
    assert_eq!(client_cancel(&seeds_for(&call, 0)), (false, Some(Vec::new())));
}

/// A held CANCEL whose image does not read is rebuilt from the INVITE,
/// stating nothing more, and counted: the INVITE's seed stands, and the
/// record serves a copy of the call.
#[test]
fn an_unreadable_held_cancel_is_rebuilt() {
    let handle = b_handle(B_BRANCH, 1);
    let mut call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(handle)));
    call::helpers::record_cancel_sent(&mut call, "b-1", Some(b"not a CANCEL".to_vec()));
    let reads = ImageReads::default();
    assert_eq!(client_cancel(&seeds_reading(&call, 0, &reads)), (false, Some(Vec::new())));
    assert_eq!(reads.cancels_rebuilt(), 1, "the rebuilt CANCEL is counted");
    assert_eq!(super::super::seed_images::unreadable_seed_image(&call, 0), None);
}

/// A held CANCEL whose image reads as another request is no CANCEL: it is
/// rebuilt from the INVITE and counted, as one that does not read.
#[test]
fn a_held_cancel_image_of_another_request_is_rebuilt() {
    let handle = b_handle(B_BRANCH, 1);
    let invite = handle.image.clone();
    let mut call = call_with(LegState::Trying, b_leg(LegState::Trying, Some(handle)));
    call::helpers::record_cancel_sent(&mut call, "b-1", Some(invite));
    let reads = ImageReads::default();
    assert_eq!(client_cancel(&seeds_reading(&call, 0, &reads)), (false, Some(Vec::new())));
    assert_eq!(reads.cancels_rebuilt(), 1, "the rebuilt CANCEL is counted");
}

/// This stack's own INFO on the b-leg's confirmed dialog, sent with the
/// image of the b-leg's INVITE handle under `branch`, its Timer F ending at
/// `deadline_ms`.
fn own_info(leg: &mut Leg, branch: &str, deadline_ms: i64) {
    let image = b_handle(branch, 2).image;
    let sent = call::SentRequest {
        branch: branch.into(),
        image,
        destination: HostPort { host: "10.0.0.9".into(), port: 5080 },
    };
    confirmed(leg).requests.push(RequestRecord::own(
        "INFO",
        2,
        sent,
        deadline_ms,
        Default::default(),
    ));
}

/// A sent record seeds a client transaction bounded by what is left of its
/// Timer F; one past its deadline seeds nothing and settles as its timeout.
#[test]
fn a_sent_record_seeds_what_is_left_of_its_timer_f_and_none_past_it() {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    own_info(&mut leg, "z9hG4bK-own-info", 30_000);
    let call = call_with(LegState::Confirmed, leg);

    let bound = seeds_for(&call, 10_000).into_iter().find_map(|s| match s {
        TxnSeed::ClientNonInvite { bound_ms, .. } => Some(bound_ms),
        _ => None,
    });
    assert_eq!(bound, Some(20_000), "the seed gives up when the first copy's Timer F would");
    assert!(overdue_sent(&call, 10_000).is_empty());

    let past = seeds_for(&call, 30_000);
    assert!(
        !past.iter().any(|s| matches!(s, TxnSeed::ClientNonInvite { .. })),
        "nothing is re-sent past the deadline"
    );
    let overdue = overdue_sent(&call, 30_000);
    assert!(
        matches!(overdue.as_slice(), [CallEvent::Timeout { branch, .. }] if branch == "z9hG4bK-own-info"),
        "the record settles as its timeout: {overdue:?}"
    );
}

/// A keepalive probe on record is its client transaction, re-sent inside its
/// Timer F under its own CSeq and branch (RFC 3261 §17.1.2.2), so the dialog's
/// sequence stays contiguous whether or not it left (§12.2.1.1); past its
/// Timer F it is neither re-sent nor settled as a timeout: its answer went to
/// the node that sent it.
#[test]
fn a_keepalive_probe_is_re_sent_inside_its_timer_f_and_owes_no_timeout_past_it() {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    let sent = call::SentRequest {
        branch: "z9hG4bK-probe".into(),
        image: b_handle("z9hG4bK-probe", 2).image,
        destination: HostPort { host: "10.0.0.9".into(), port: 5080 },
    };
    confirmed(&mut leg).requests.push(RequestRecord {
        author: Some(call::KEEPALIVE_AUTHOR.into()),
        ..RequestRecord::own("OPTIONS", 2, sent, 30_000, Default::default())
    });
    let call = call_with(LegState::Confirmed, leg);

    let bound = seeds_for(&call, 10_000).into_iter().find_map(|s| match s {
        TxnSeed::ClientNonInvite { bound_ms, .. } => Some(bound_ms),
        _ => None,
    });
    assert_eq!(bound, Some(20_000), "the probe is re-sent for what is left of its Timer F");
    assert!(overdue_sent(&call, 10_000).is_empty());

    assert!(
        !seeds_for(&call, 30_000).iter().any(|s| matches!(s, TxnSeed::ClientNonInvite { .. })),
        "nothing is re-sent past the deadline"
    );
    assert!(overdue_sent(&call, 30_000).is_empty(), "no probe times out past it");
}

/// The caller's INFO relayed onto the b-leg's confirmed dialog under
/// `branch`, its Timer F ending at `deadline_ms`.
fn relayed_info(leg: &mut Leg, branch: &str, deadline_ms: i64) {
    let sent = call::SentRequest {
        branch: branch.into(),
        image: b_handle(branch, 2).image,
        destination: HostPort { host: "10.0.0.9".into(), port: 5080 },
    };
    confirmed(leg).requests.push(RequestRecord {
        source_vias: vec![format!("SIP/2.0/UDP 10.0.0.1:5060;branch={A_BRANCH}-info")],
        source_call_id: "acid@alice".into(),
        source_from: "<sip:alice@10.0.0.1>;tag=atag".into(),
        source_to: "<sip:bob@10.0.0.9>;tag=svca".into(),
        sent: Some(sent),
        deadline_ms: Some(deadline_ms),
        ..RequestRecord::relayed("INFO", 2, 2)
    });
}

/// The branches of the server non-INVITE seeds.
fn server_non_invite_branches(seeds: &[TxnSeed]) -> Vec<String> {
    seeds
        .iter()
        .filter_map(|s| match s {
            TxnSeed::ServerNonInvite { request, .. } => {
                Some(request.top_via().branch().unwrap_or_default().to_string())
            }
            _ => None,
        })
        .collect()
}

/// A relay seeds both halves while its Timer F runs; past its deadline it
/// settles as its timeout, which answers its originator nothing, so its
/// received half is not seeded either.
#[test]
fn a_relay_past_its_deadline_seeds_neither_half() {
    let mut leg = b_leg(LegState::Confirmed, Some(b_handle(B_BRANCH, 1)));
    relayed_info(&mut leg, "z9hG4bK-relayed-info", 30_000);
    let call = call_with(LegState::Confirmed, leg);
    let info = format!("{A_BRANCH}-info");

    assert_eq!(server_non_invite_branches(&seeds_for(&call, 10_000)), [info]);
    let past = seeds_for(&call, 30_000);
    assert!(
        !past.iter().any(|s| matches!(s, TxnSeed::ClientNonInvite { .. })),
        "nothing is re-sent past the deadline"
    );
    assert!(server_non_invite_branches(&past).is_empty(), "nor awaits its final: {past:?}");
    assert_eq!(overdue_sent(&call, 30_000).len(), 1, "the record settles as its timeout");
}
