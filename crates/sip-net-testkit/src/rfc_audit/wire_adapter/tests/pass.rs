//! One audit pass: every row reads the same projections of the recording,
//! each built at most once whatever the row count, the wire positions only
//! when a rule finds a violation to place.

use std::sync::Arc;
use std::time::Duration;

use layer_harness::{Recorder, RunContext};
use sip_net::BindUdpOpts;

use super::*;
use crate::contracts::{with_all_contracts, ScopedAuditOptions};
use crate::rfc_audit::{builds, evaluate_rfc_audit, rfc_cross_message_rules};
use crate::simulated::SimulatedSignalingNetwork;

/// A hop declared `{Proxy}` that forwards the B2BUA's b-leg INVITE.
const HOP: &str = "127.0.0.1:5090";

/// A call recorded at a B2BUA and at a forwarding hop: the caller's first
/// INVITE copy lost to the loss model and retransmitted, two finals on the
/// a-leg's INVITE transaction, a reused in-dialog CSeq, and the b-leg the
/// B2BUA originates passed on by the hop.
fn recorded_call() -> Vec<Stamped<SignalingNetworkEvent>> {
    use crate::types::RecvDisposition::{Delivered, LossModel};
    let invite = req_sdp("INVITE", "z9hG4bK-i1", 1, None, Some(AUDIO_OFFER));
    vec![
        bind_roles(SUT, HashSet::from([UaRole::Uac, UaRole::Uas]), 0),
        bind_roles(HOP, HashSet::from([UaRole::Proxy]), 1),
        arrival(SUT, invite.clone(), ALICE, 2, LossModel, None),
        arrival(SUT, invite, ALICE, 3, Delivered, Some(2)),
        sent(SUT, b_leg_invite("z9hG4bK-b1"), HOP, 4),
        recv(HOP, b_leg_invite("z9hG4bK-b1"), SUT, 5),
        sent(HOP, b_leg_invite("z9hG4bK-b2"), BOB, 6),
        sent(SUT, resp(487, 1, "INVITE", "bt", "z9hG4bK-i1"), ALICE, 7),
        recv(SUT, req("ACK", "z9hG4bK-i1", 1, Some("bt")), ALICE, 8),
        sent(SUT, resp(603, 1, "INVITE", "bt", "z9hG4bK-i1"), ALICE, 9),
        recv(SUT, req("OPTIONS", "z9hG4bK-o", 2, Some("bt")), ALICE, 10),
        recv(SUT, req("BYE", "z9hG4bK-b", 2, Some("bt")), ALICE, 11),
    ]
}

/// Every projection a pass offers over a recording with no re-send below it,
/// built once.
fn each_once() -> builds::Built {
    [
        "loss_facts",
        "party_views",
        "positions",
        "proxy_only_lanes",
        "recorded",
        "relay_lanes",
        "views",
        "whole_call",
    ]
    .into_iter()
    .map(|projection| (projection, 1))
    .collect()
}

/// The whole suite reads one set of projections: the bind views, their
/// observations, the whole call's view, the recorded parties, the modeled
/// drops, the skipped lanes and, over a trace a rule finds violated, the wire
/// positions are each built once per pass, not once per row.
#[test]
fn an_audit_pass_builds_each_projection_once_whatever_the_row_count() {
    let evs = recorded_call();
    let rows = rfc_cross_message_rules().len();
    assert!(rows > 1, "the suite runs {rows} rows");
    builds::take();
    let audit = evaluate_rfc_audit(&evs);
    let built = builds::take();
    assert!(!audit.findings.is_empty(), "the trace exercises the suite");
    assert_eq!(built, each_once(), "builds over {rows} rows");
}

/// A pass over a recording that holds a re-sent request projects the views
/// with it once, beside the views without it.
#[test]
fn an_audit_pass_projects_the_resent_requests_once() {
    let mut evs = recorded_call();
    evs.push(re_emit(ALICE, req("BYE", "z9hG4bK-b", 2, Some("bt")), SUT, 12));
    builds::take();
    let _ = evaluate_rfc_audit(&evs);
    let mut expected = each_once();
    expected.insert("resent_views", 1);
    assert_eq!(builds::take(), expected);
}

/// A SIP message of `start` and `headers`, its Content-Length stated, with an
/// SDP `body` when one is given.
fn message(start: &str, headers: &str, body: Option<&str>) -> Vec<u8> {
    let body = body.unwrap_or("");
    let ctype = if body.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
    format!("{start}\r\n{headers}{ctype}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

/// The methods and extensions a dialog-creating INVITE and its 200 state
/// (RFC 3261 §13.2.1, §20.37).
const CAPABILITIES: &str = "Allow: INVITE, ACK, CANCEL, BYE, OPTIONS\r\nSupported: replaces\r\n";

/// The headers alice's requests and bob's responses share, on the request
/// of `branch` and `cseq`, with bob's tag once the dialog stands.
fn dialog_headers(branch: &str, cseq: &str, to_tag: bool) -> String {
    let tag = if to_tag { ";tag=bt" } else { "" };
    format!(
        "Via: SIP/2.0/UDP 127.0.0.1:5060;branch={branch}\r\nFrom: <{A}>;tag=at\r\n\
         To: <{B}>{tag}\r\nCall-ID: cid-clean@127.0.0.1\r\nCSeq: {cseq}\r\n"
    )
}

/// A call alice places to bob and ends, every message delivered and
/// compliant: INVITE with an offer, 200 with the answer, ACK, BYE and its 200.
fn compliant_call() -> Vec<Stamped<SignalingNetworkEvent>> {
    let invite = message(
        &format!("INVITE {B} SIP/2.0"),
        &format!(
            "{}Max-Forwards: 70\r\nContact: <sip:alice@127.0.0.1:5060>\r\n{CAPABILITIES}",
            dialog_headers("z9hG4bK-c1", "1 INVITE", false)
        ),
        Some(AUDIO_OFFER),
    );
    let ok = message(
        "SIP/2.0 200 OK",
        &format!(
            "{}Contact: <sip:bob@127.0.0.1:5070>\r\n{CAPABILITIES}",
            dialog_headers("z9hG4bK-c1", "1 INVITE", true)
        ),
        Some(AUDIO_ANSWER),
    );
    let in_dialog = |method: &str, branch: &str, cseq: &str| {
        message(
            &format!("{method} sip:bob@127.0.0.1:5070 SIP/2.0"),
            &format!("{}Max-Forwards: 70\r\n", dialog_headers(branch, cseq, true)),
            None,
        )
    };
    let ack = in_dialog("ACK", "z9hG4bK-c2", "1 ACK");
    let bye = in_dialog("BYE", "z9hG4bK-c3", "2 BYE");
    let bye_ok = message("SIP/2.0 200 OK", &dialog_headers("z9hG4bK-c3", "2 BYE", true), None);
    vec![
        bind_roles(ALICE, HashSet::from([UaRole::Uac]), 0),
        bind_roles(BOB, HashSet::from([UaRole::Uas]), 1),
        sent(ALICE, invite.clone(), BOB, 2),
        recv(BOB, invite, ALICE, 3),
        sent(BOB, ok.clone(), ALICE, 4),
        recv(ALICE, ok, BOB, 5),
        sent(ALICE, ack.clone(), BOB, 6),
        recv(BOB, ack, ALICE, 7),
        sent(ALICE, bye.clone(), BOB, 8),
        recv(BOB, bye, ALICE, 9),
        sent(BOB, bye_ok.clone(), ALICE, 10),
        recv(ALICE, bye_ok, BOB, 11),
    ]
}

/// A pass over a trace no rule finds violated builds no wire positions: they
/// only place a finding.
#[test]
fn an_audit_pass_over_a_compliant_call_builds_no_wire_positions() {
    let evs = compliant_call();
    builds::take();
    let audit = evaluate_rfc_audit(&evs);
    let built = builds::take();
    assert!(audit.findings.is_empty(), "{:?}", audit.findings);
    assert_eq!(built.get("views"), Some(&1), "the suite ran: {built:?}");
    assert_eq!(built.get("positions"), None, "{built:?}");
}

/// A recorded network auditing with the default list, one INVITE delivered
/// on it.
async fn recorded_invite() -> crate::WrappedNetwork {
    let opts =
        ScopedAuditOptions { cross_message_rules: rfc_cross_message_rules(), ..Default::default() };
    let wrapped = with_all_contracts(
        Arc::new(SimulatedSignalingNetwork::new(0)),
        Recorder::fake(),
        RunContext::RealRun,
        opts,
        false,
    );
    deliver_invite(&wrapped, "z9hG4bK-i1").await;
    wrapped
}

/// ALICE's INVITE on `branch` reaches the SUT over `wrapped`.
async fn deliver_invite(wrapped: &crate::WrappedNetwork, branch: &str) {
    let net = wrapped.network.clone();
    let a = net.bind_udp(BindUdpOpts::new(ALICE.parse().unwrap(), 64)).await.unwrap();
    let b = net.bind_udp(BindUdpOpts::new(SUT.parse().unwrap(), 64)).await.unwrap();
    a.send_to(&req("INVITE", branch, 1, None), b.local_addr()).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), b.recv()).await.unwrap();
}

/// The layer-close audit runs its rule list over one pass as well.
#[tokio::test]
async fn the_layer_close_audit_builds_each_projection_once() {
    let wrapped = recorded_invite().await;
    builds::take();
    wrapped.recording.close().await.unwrap();
    assert_eq!(builds::take(), each_once());
}

/// A close judges the events the recording's audit already judged from that
/// run, with the same findings, and the audit is the one the free evaluator
/// makes of the same events.
#[tokio::test]
async fn a_close_after_the_audit_of_the_same_events_judges_none_again() {
    let (audited, plain) = (recorded_invite().await, recorded_invite().await);
    let audit = audited.recording.rfc_audit(&audited.recording.channel().snapshot());
    let own = evaluate_rfc_audit(&audited.recording.channel().snapshot());
    assert!(!audit.findings.is_empty(), "the unanswered INVITE exercises the suite");
    assert_eq!(format!("{audit:?}"), format!("{own:?}"));
    builds::take();
    audited.recording.close().await.unwrap();
    assert_eq!(builds::take(), builds::Built::new(), "nothing is judged again");
    plain.recording.close().await.unwrap();
    let anomalies = |w: &crate::WrappedNetwork| {
        let found = w.recording.recorder().anomalies();
        found.iter().map(|a| format!("{} {} {:?}", a.check, a.detail, a.bind_key)).collect()
    };
    let (reused, judged): (Vec<String>, Vec<String>) = (anomalies(&audited), anomalies(&plain));
    assert!(!judged.is_empty(), "the close reports the suite's findings");
    assert_eq!(reused, judged);
}

/// An event recorded after the audit is judged by the close.
#[tokio::test]
async fn a_close_judges_what_was_recorded_since_the_audit() {
    let wrapped = recorded_invite().await;
    let _ = wrapped.recording.rfc_audit(&wrapped.recording.channel().snapshot());
    deliver_invite(&wrapped, "z9hG4bK-i2").await;
    builds::take();
    wrapped.recording.close().await.unwrap();
    assert_eq!(builds::take().get("views"), Some(&1));
}

/// A hop that forwards the caller's dialog-establishing INVITE (a relay lane)
/// to a B2BUA whose caller is a recorded bind of its own.
fn relayed_call() -> Vec<Stamped<SignalingNetworkEvent>> {
    let invite = || req("INVITE", "z9hG4bK-r1", 1, None);
    vec![
        bind_roles(ALICE, HashSet::from([UaRole::Uac]), 0),
        sent(ALICE, invite(), HOP, 1),
        recv(HOP, invite(), ALICE, 2),
        sent(HOP, invite(), SUT, 3),
        recv(SUT, invite(), HOP, 4),
        sent(SUT, resp(180, 1, "INVITE", "bt", "z9hG4bK-r1"), HOP, 5),
        sent(SUT, resp(200, 1, "INVITE", "bt", "z9hG4bK-r1"), HOP, 6),
        recv(HOP, resp(200, 1, "INVITE", "bt", "z9hG4bK-r1"), SUT, 7),
        sent(HOP, resp(200, 1, "INVITE", "bt", "z9hG4bK-r1"), ALICE, 8),
        recv(ALICE, resp(200, 1, "INVITE", "bt", "z9hG4bK-r1"), HOP, 9),
    ]
}

/// A rule's findings and the occasions it noted, over a pass shared by every
/// row of every list run before it, are the ones it finds over a pass of its
/// own: sharing changes no finding, order, lane, position, charged party or
/// occasion, unscoped or scoped.
#[test]
fn a_shared_pass_finds_what_a_pass_per_rule_finds() {
    let lists: Vec<Vec<Arc<dyn CrossMessageAuditRule>>> = vec![
        rfc_cross_message_rules().to_vec(),
        crate::rfc_audit::rfc_cross_message_rules_scoped(HashSet::from([ALICE.to_string()])),
        crate::rfc_audit::rfc_cross_message_rules_scoped(HashSet::from([BOB.to_string()])),
    ];
    let mut found = 0;
    let mut occasions = 0;
    for evs in [recorded_call(), relayed_call()] {
        let projections = Projections::default();
        let shared = AuditPass::new(&projections, &evs);
        for rule in lists.iter().flatten() {
            let own = crate::rfc_audit::occasions::tallied(|| rule.check_positioned(&evs));
            let in_shared = crate::rfc_audit::occasions::tallied(|| rule.check_pass(&shared));
            assert_eq!(in_shared, own, "{}", rule.name());
            found += own.0.len();
            occasions += own.1.len();
        }
    }
    assert!(found > 0 && occasions > 0, "the traces exercise the suite");
}

/// The pass's recorded parties with a consumer's scoped-out binds added hold
/// the parties a recording built with those binds scoped out holds.
#[test]
fn the_scoped_recording_of_a_pass_is_the_recording_built_scoped() {
    use crate::rfc_audit::recorded::Recorded;
    let parties = [
        ALICE,
        BOB,
        SUT,
        HOP,
        "127.0.0.1:5999",
        "127.0.0.2:5060",
        "127.0.0.3:5060",
        "lane-without-addr",
    ];
    for evs in [recorded_call(), relayed_call()] {
        let projections = Projections::default();
        let pass = AuditPass::new(&projections, &evs);
        let visible: Vec<_> = evs
            .iter()
            .filter(|s| crate::contracts::audit_visible_event(&s.event))
            .cloned()
            .collect();
        for scoped_out in [
            HashSet::new(),
            HashSet::from([ALICE.to_string()]),
            HashSet::from([BOB.to_string(), "127.0.0.2:5060".to_string()]),
            // A key that names an address with a suffix is held by that address.
            HashSet::from(["127.0.0.3:5060#x".to_string()]),
        ] {
            let built = Recorded::of(&visible, &scoped_out);
            let scoped = pass.recorded().scoped(&scoped_out);
            for party in parties {
                assert_eq!(scoped.holds(party), built.holds(party), "{party} of {scoped_out:?}");
            }
        }
    }
}

/// A finding's offending position indexes the audit's wire entries, which
/// leave the arrival the loss model dropped out: the second final on the
/// a-leg's INVITE transaction, sent after that drop, is the entry it names.
#[test]
fn a_position_after_a_dropped_arrival_indexes_the_audit_wire_entries() {
    let evs = recorded_call();
    let findings = evaluate_rfc_audit(&evs).findings;
    let single_final = rfc_rules::RuleId::SingleFinalPerServerTxn.token();
    let finding = findings.iter().find(|f| f.rule == single_final).expect("{findings:?}");
    let entries = crate::rfc_audit::audit_wire_entries(&evs);
    assert_eq!(finding.offending, Some(6), "{finding:?}");
    assert_eq!(entries[5].seq, 9, "the 603 the B2BUA sent after its 487");
    assert_eq!(finding.at_ms, Some(entries[5].sent_ms), "dated as it left");
}

/// A party view holds its members' streams in event order, a datagram one
/// member sent another once, as sent, under strictly rising stamps (two
/// members' events in one millisecond included); a bind
/// with no other in its party keeps its own view.
#[test]
fn a_party_view_merges_its_members_once_in_event_order() {
    const ALICE_SEND: &str = "127.0.0.1:40000";
    let mut events = vec![
        sent(ALICE_SEND, req("INVITE", "z9hG4bK-i1", 1, None), BOB, 0),
        recv(BOB, req("INVITE", "z9hG4bK-i1", 1, None), ALICE_SEND, 1),
        sent(BOB, resp(200, 1, "INVITE", "bt", "z9hG4bK-i1"), ALICE, 2),
        recv(ALICE, resp(200, 1, "INVITE", "bt", "z9hG4bK-i1"), BOB, 3),
        sent(ALICE_SEND, req("ACK", "z9hG4bK-a1", 1, Some("bt")), BOB, 4),
        recv(BOB, req("ACK", "z9hG4bK-a1", 1, Some("bt")), ALICE_SEND, 5),
        sent(ALICE_SEND, req("OPTIONS", "z9hG4bK-o", 2, Some("bt")), ALICE, 6),
        recv(ALICE, req("OPTIONS", "z9hG4bK-o", 2, Some("bt")), ALICE_SEND, 7),
    ];
    events[3].at_ms = events[0].at_ms;
    let projections = Projections::default();
    let pass = AuditPass::new(&projections, &events);
    let views = pass.party_views();
    let of = |bind: &str| {
        let view = views.iter().find(|j| j.view.bind == bind).expect("a view").view;
        let seqs: Vec<u64> = view.meta.iter().map(|(seq, _)| *seq).collect();
        let stamps: Vec<u64> = view.msgs.iter().map(|m| m.at_us).collect();
        (seqs, stamps)
    };
    let (seqs, stamps) = of(ALICE);
    assert_eq!(seqs, [0, 3, 4, 6], "the OPTIONS stands once, as sent");
    assert_eq!(of(ALICE_SEND).0, seqs, "both members read one stream");
    assert!(stamps.windows(2).all(|w| w[0] < w[1]), "strictly rising: {stamps:?}");
    assert_eq!(of(BOB).0, [1, 2, 5], "a party of one bind keeps its own view");
}
