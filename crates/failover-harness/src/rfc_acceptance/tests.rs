use std::collections::HashSet;

use sip_net_testkit::RecordedSipEntry;

use super::*;
use crate::proxy_reads::ProxyReads;
use crate::windows::row;

fn entry(seq: u64, raw: String) -> RecordedSipEntry {
    RecordedSipEntry {
        seq,
        from: "127.0.0.1:5080".parse().unwrap(),
        to: "127.0.0.1:5070".parse().unwrap(),
        raw: raw.into_bytes(),
        sent_ms: seq,
        received_ms: None,
        delivered: true,
        recv_note: None,
        reemit: None,
        from_lane: None,
        to_lane: None,
    }
}

fn request(method: &str, cseq: u32, branch: &str) -> String {
    format!(
        "{method} sip:b@x SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\nVia: SIP/2.0/UDP 127.0.0.1:5080;branch={branch}\r\n\
         From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\nCall-ID: c1\r\n\
         CSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
    )
}

fn opened(ids: &[&str], from_seq: u64) -> RfcAcceptance {
    let mut acceptance = RfcAcceptance::default();
    for id in ids {
        acceptance.open_row(row(id).expect("a row of the table"), from_seq);
    }
    acceptance
}

/// `events` with every bind an endpoint.
fn audited(events: &[Stamped<SignalingNetworkEvent>]) -> AuditedEvents {
    AuditedEvents::of(events.to_vec(), HashSet::new(), &[])
}

const PROXY: &str = "127.0.0.1:5080";
const WORKER: &str = "127.0.0.1:5091";
const OTHER_WORKER: &str = "127.0.0.1:5092";
const UNACKED_NON_2XX: &str = "unacked-invite-non-2xx-final";

fn sent(raw: String, to: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
    sent_at(PROXY, raw, to, seq)
}

fn taken(raw: String, src: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
    taken_at(PROXY, raw, src, seq)
}

fn sent_at(bind: &str, raw: String, to: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
    let event = SignalingNetworkEvent::SendCalled {
        bind_key: bind.to_string(),
        to: to.parse().unwrap(),
        msg: raw.into_bytes(),
    };
    Stamped { event, seq, at_ms: seq }
}

fn taken_at(bind: &str, raw: String, src: &str, seq: u64) -> Stamped<SignalingNetworkEvent> {
    let event = SignalingNetworkEvent::RecvItem {
        bind_key: bind.to_string(),
        disposition: sip_net::types::RecvDisposition::Delivered,
        wire: sip_net_testkit::WireStamp::of_bytes(raw.as_bytes()),
        packet: sip_net::types::UdpPacket::unparsed(raw.into_bytes(), src.parse().unwrap(), None),
    };
    Stamped { event, seq, at_ms: seq }
}

/// The proxy INVITEs a worker, takes its 486 and ACKs another worker,
/// where RFC 3261 §17.1.1.3 owes the ACK at the INVITE's destination.
fn acked_at_another_worker() -> Vec<Stamped<SignalingNetworkEvent>> {
    let head = |start: &str, cseq: &str, to_tag: &str| {
        format!(
            "{start}\r\nVia: SIP/2.0/UDP {PROXY};branch=z9hG4bK-w1\r\nMax-Forwards: 70\r\n\
             From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>{to_tag}\r\nCall-ID: c1\r\nCSeq: {cseq}\r\n"
        )
    };
    let invite = head("INVITE sip:b@x SIP/2.0", "1 INVITE", "")
        + &format!("Contact: <sip:a@{PROXY}>\r\nAllow: INVITE, ACK, CANCEL, BYE\r\n")
        + "Supported: timer\r\nContent-Length: 0\r\n\r\n";
    let busy = head("SIP/2.0 486 Busy Here", "1 INVITE", ";tag=b") + "Content-Length: 0\r\n\r\n";
    let ack = head("ACK sip:b@x SIP/2.0", "1 ACK", ";tag=b") + "Content-Length: 0\r\n\r\n";
    vec![sent(invite, WORKER, 1), taken(busy, WORKER, 2), sent(ack, OTHER_WORKER, 3)]
}

#[test]
fn an_ack_at_another_worker_is_informative_only_inside_the_sut() {
    let acceptance = RfcAcceptance::default();
    let events = acked_at_another_worker();
    let rules = |findings: &[Finding]| -> Vec<String> {
        findings.iter().map(|(rule, ..)| rule.clone()).collect()
    };
    let run = ServingChanges::default();
    let inside = acceptance.partition(&audited(&events), |_| true, run, &OwnerFacts::default());
    assert_eq!(rules(&inside.gating), Vec::<String>::new());
    assert_eq!(rules(&inside.informative), [UNACKED_NON_2XX]);

    let border =
        acceptance.partition(&audited(&events), |bind| bind == PROXY, run, &OwnerFacts::default());
    assert_eq!(rules(&border.gating), [UNACKED_NON_2XX]);
    assert!(border.informative.is_empty(), "a hop to a simulated party gates");
}

const CALLER: &str = "127.0.0.1:5060";
const EXTRA_TRYING: &str = "proxy-100-trying-not-forwarded";

/// A caller sends an initial INVITE to the proxy, which forwards it to a
/// worker and relays that worker's 100, then relays a 100 of the same
/// INVITE from another worker: the caller takes two 100s for her one
/// INVITE. Both binds record each message they sent or took, so the
/// proxy, taking and sending the one establishing INVITE, is a relay lane
/// the rule does not judge as the 100s' taker.
fn a_100_from_each_of_two_workers() -> Vec<Stamped<SignalingNetworkEvent>> {
    let caller_via = format!("Via: SIP/2.0/UDP {CALLER};branch=z9hG4bK-c1\r\n");
    let proxy_via = format!("Via: SIP/2.0/UDP {PROXY};branch=z9hG4bK-p1\r\n");
    let dialog = "From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\n";
    let invite = |vias: &str| {
        format!(
            "INVITE sip:b@x SIP/2.0\r\n{vias}Max-Forwards: 70\r\n{dialog}\
             Contact: <sip:a@{CALLER}>\r\nContent-Length: 0\r\n\r\n"
        )
    };
    let trying =
        |vias: &str| format!("SIP/2.0 100 Trying\r\n{vias}{dialog}Content-Length: 0\r\n\r\n");
    let both = format!("{proxy_via}{caller_via}");
    vec![
        sent_at(CALLER, invite(&caller_via), PROXY, 1),
        taken(invite(&caller_via), CALLER, 2),
        sent(invite(&both), WORKER, 3),
        taken(trying(&both), WORKER, 4),
        sent(trying(&caller_via), CALLER, 5),
        taken_at(CALLER, trying(&caller_via), PROXY, 6),
        taken(trying(&both), OTHER_WORKER, 7),
        sent(trying(&caller_via), CALLER, 8),
        taken_at(CALLER, trying(&caller_via), PROXY, 9),
    ]
}

fn of_rule<'a, T>(findings: &'a [T], finding: impl Fn(&'a T) -> &'a Finding) -> Vec<&'a T> {
    findings.iter().filter(|f| finding(f).0 == EXTRA_TRYING).collect()
}

#[test]
fn a_callers_100_a_change_of_serving_node_explains_is_explained() {
    let acceptance = RfcAcceptance::default();
    let events = a_100_from_each_of_two_workers();
    let at_the_proxy = |bind: &str| bind == PROXY;

    let unexplained = acceptance.partition(
        &audited(&events),
        at_the_proxy,
        ServingChanges::default(),
        &OwnerFacts::default(),
    );
    assert_eq!(of_rule(&unexplained.gating, |f| f).len(), 1, "a run that changed no node");
    assert!(of_rule(&unexplained.explained, |(f, _)| f).is_empty());

    for run in [
        ServingChanges { reasked: true, ..Default::default() },
        ServingChanges { relayed: true, ..Default::default() },
    ] {
        let out =
            acceptance.partition(&audited(&events), at_the_proxy, run, &OwnerFacts::default());
        let explained = of_rule(&out.explained, |(f, _)| f);
        assert_eq!(explained.len(), 1, "{run:?}");
        let ((_, lane, _), promise) = explained[0];
        assert_eq!((lane.as_str(), *promise), (CALLER, "ADR-0055 §11 (a change of serving node)"));
        assert!(of_rule(&out.gating, |f| f).is_empty(), "{run:?}");
        assert!(of_rule(&out.informative, |f| f).is_empty(), "{run:?}");
    }
}

#[test]
fn the_full_suite_gates_an_ack_at_another_worker_only_at_the_border() {
    let acceptance = RfcAcceptance::default();
    let events = acked_at_another_worker();
    let rules = |findings: Vec<sip_net_testkit::RfcFinding>| -> Vec<String> {
        findings.into_iter().map(|f| f.rule).collect()
    };
    let run = ServingChanges::default();
    let inside = acceptance.full_suite_gating(&events, |_| true, run, &OwnerFacts::default());
    assert!(rules(inside).iter().all(|r| r != UNACKED_NON_2XX), "both ends under test");
    let border =
        acceptance.full_suite_gating(&events, |bind| bind == PROXY, run, &OwnerFacts::default());
    assert!(rules(border).iter().any(|r| r == UNACKED_NON_2XX), "a simulated worker gates");
}

const TIER_RULE: &str = "response-destination";
const ELSEWHERE: &str = "127.0.0.1:5999";

/// A 200 carrying `vias`, topmost first.
fn ok_through(vias: &[&str]) -> String {
    let vias: String = vias.iter().map(|v| format!("Via: SIP/2.0/UDP {v}\r\n")).collect();
    format!(
        "SIP/2.0 200 OK\r\n{vias}From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\n\
         Call-ID: c1\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n"
    )
}

/// How the findings of [`TIER_RULE`] over a run classify.
#[derive(Debug, Default, PartialEq)]
struct Tier {
    gating: usize,
    explained: usize,
    informative: usize,
    full_suite: usize,
}

/// The findings of [`TIER_RULE`] over `events`, the proxy and both workers
/// under test, the proxy holding every worker but `gone` at its address.
fn tier(events: &[Stamped<SignalingNetworkEvent>], gone: &[&str]) -> Tier {
    let acceptance = RfcAcceptance::default();
    let ours = |bind: &str| [PROXY, WORKER, OTHER_WORKER].contains(&bind);
    let mut proxy = ProxyReads::on([PROXY.to_string()]);
    let mut owners = OwnerFacts::default();
    for (ordinal, at) in [("b1", WORKER), ("b2", OTHER_WORKER)] {
        proxy.read(at.parse().unwrap(), !gone.contains(&at), 0, 0);
        owners.workers.insert(ordinal.into(), HashSet::from([at.parse().unwrap()]));
    }
    owners.proxies.push(proxy);
    let run = ServingChanges::default();
    let out = acceptance.partition(&audited(events), ours, run, &owners);
    let full = acceptance.full_suite_gating(events, ours, run, &owners);
    let of_tier = |(rule, ..): &&Finding| rule == TIER_RULE;
    Tier {
        gating: out.gating.iter().filter(of_tier).count(),
        explained: out.explained.iter().map(|(f, _)| f).filter(of_tier).count(),
        informative: out.informative.iter().filter(of_tier).count(),
        full_suite: full.iter().filter(|f| f.rule == TIER_RULE).count(),
    }
}

#[test]
fn a_rule_gating_the_sut_gates_our_server_at_the_border() {
    let events = [sent_at(PROXY, ok_through(&[CALLER]), ELSEWHERE, 1)];
    assert_eq!(tier(&events, &[]), Tier { gating: 1, full_suite: 1, ..Tier::default() });
}

#[test]
fn a_rule_gating_the_sut_drops_a_simulated_partys_finding() {
    let events = [sent_at(CALLER, ok_through(&[PROXY]), ELSEWHERE, 1)];
    assert_eq!(tier(&events, &[]), Tier::default());
}

#[test]
fn a_response_relayed_to_the_other_owner_is_explained_only_with_the_named_one_gone() {
    let ours = format!("{PROXY};branch=z9hG4bK-p;w_pri=b1;w_bak=b2");
    let next = format!("{WORKER};branch=z9hG4bK-w");
    let events = [
        taken(ok_through(&[&ours, &next]), CALLER, 1),
        sent(ok_through(&[&next]), OTHER_WORKER, 2),
    ];
    assert_eq!(tier(&events, &[WORKER]), Tier { explained: 1, ..Tier::default() });
    assert_eq!(tier(&events, &[]), Tier { gating: 1, full_suite: 1, ..Tier::default() });
}

#[test]
fn a_response_sent_to_another_worker_with_no_owner_named_gates() {
    let events = [sent(ok_through(&[WORKER]), OTHER_WORKER, 1)];
    assert_eq!(tier(&events, &[]), Tier { gating: 1, full_suite: 1, ..Tier::default() });
}

/// The proxy offers a worker a stream it only sends on; the worker answers
/// that it sends too (RFC 3264 §6.1).
fn a_sendrecv_answer_to_a_sendonly_offer() -> Vec<Stamped<SignalingNetworkEvent>> {
    let message = |start: &str, to_tag: &str, party: &str, direction: &str| {
        let sdp = format!(
            "v=0\r\no=x 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
             m=audio 10000 RTP/AVP 0\r\na={direction}\r\n"
        );
        format!(
            "{start}\r\nVia: SIP/2.0/UDP {PROXY};branch=z9hG4bK-o\r\nMax-Forwards: 70\r\n\
             From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>{to_tag}\r\nCall-ID: c1\r\n\
             CSeq: 1 INVITE\r\nContact: <sip:x@{party}>\r\n\
             Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        )
    };
    let offer = message("INVITE sip:b@x SIP/2.0", "", PROXY, "sendonly");
    let answer = message("SIP/2.0 200 OK", ";tag=b", WORKER, "sendrecv");
    vec![sent(offer, WORKER, 1), taken(answer, WORKER, 2)]
}

#[test]
fn a_tier_rule_informative_inside_the_sut_gates_only_at_its_border() {
    let events = a_sendrecv_answer_to_a_sendonly_offer();
    let classified = |ours: &[&str]| {
        let is_sut = |bind: &str| ours.contains(&bind);
        let (run, owners) = (ServingChanges::default(), OwnerFacts::default());
        let out = RfcAcceptance::default().partition(&audited(&events), is_sut, run, &owners);
        let of = |findings: &[Finding]| {
            findings.iter().filter(|f| f.0 == "answer-direction-matches-offer").count()
        };
        (of(&out.gating), of(&out.informative))
    };
    assert_eq!(classified(&[PROXY, WORKER]), (0, 1), "inside");
    assert_eq!(classified(&[WORKER]), (1, 0), "at the border");
    assert_eq!(classified(&[PROXY]), (0, 0), "a simulated party's");
}

#[test]
fn a_scoped_out_worker_is_judged_by_the_rules_decided_at_one_node_alone() {
    let without_max_forwards = request("INFO", 5, "z9hG4bK-i");
    let events = vec![
        sent_at(WORKER, ok_through(&[PROXY]), ELSEWHERE, 1),
        sent_at(WORKER, without_max_forwards, PROXY, 2),
    ];
    let gating = |scoped_out: &[&str]| -> Vec<String> {
        let scoped_out = scoped_out.iter().map(|b| b.to_string()).collect();
        let view = AuditedEvents::of(events.clone(), scoped_out, &[]);
        let (run, owners) = (ServingChanges::default(), OwnerFacts::default());
        let out = RfcAcceptance::default().partition(&view, |b| b == WORKER, run, &owners);
        out.gating.into_iter().map(|(rule, ..)| rule).collect()
    };
    assert!(gating(&[]).contains(&"max-forwards".to_string()), "{:?}", gating(&[]));
    assert_eq!(gating(&[WORKER]), [TIER_RULE]);
}

/// The worker that takes a call over ACKs a refusal on the Route of the INVITE the
/// lost one sent; holding nothing of it, by the refusal alone.
#[test]
fn an_ack_is_judged_by_the_invite_another_worker_sent() {
    let row = |raw: String, to: &str, route: &str| {
        raw.replace("To: <sip:b@x>;tag=b", to).replacen(
            "CSeq",
            &format!("Max-Forwards: 70\r\n{route}CSeq"),
            1,
        )
    };
    let hop = "Route: <sip:127.0.0.1:5075;lr>\r\n";
    let routes = &format!("Route: <sip:127.0.0.1:5080;outbound;lr>\r\n{hop}");
    let judged = |invited_to: &str, invited_by: &str, ended: bool, acked_on: &str| {
        let mut events = vec![
            sent_at(
                invited_by,
                row(request("INVITE", 5, "z9hG4bK-i"), invited_to, routes),
                PROXY,
                1,
            ),
            sent_at(
                OTHER_WORKER,
                row(request("ACK", 5, "z9hG4bK-i"), "To: <sip:b@x>;tag=b", acked_on),
                PROXY,
                3,
            ),
        ];
        if ended {
            events.insert(1, sent_at(PROXY, request("BYE", 9, "z9hG4bK-e"), OTHER_WORKER, 2));
        }
        let workers = [WORKER, OTHER_WORKER].map(str::to_string);
        let view = AuditedEvents::of(events, HashSet::from(workers.clone()), &workers);
        let (run, owners) = (ServingChanges::default(), OwnerFacts::default());
        let is_sut = |b: &str| b == WORKER || b == OTHER_WORKER;
        let out = RfcAcceptance::default().partition(&view, is_sut, run, &owners);
        let of_the_rule = |rule: &str| rule == "ack-preserves-invite-route";
        let gating = out.gating.iter().filter(|f| of_the_rule(&f.0)).count();
        (gating, out.explained.iter().filter(|(f, _)| of_the_rule(&f.0)).count())
    };
    let (dialling, in_dialog) = ("To: <sip:b@x>", "To: <sip:b@x>;tag=b");
    let (proxy, elsewhere) = ("Route: <sip:127.0.0.1:5080;lr>\r\n", "<sip:127.0.0.1:5074;lr>");
    let rebuilt = &format!("{proxy}{hop}");
    for lost in [proxy, hop, "", &format!("{proxy}Route: {elsewhere}\r\n")] {
        assert_eq!(judged(dialling, WORKER, false, lost), (1, 0), "a hop is lost: {lost}");
    }
    assert_eq!(judged(in_dialog, WORKER, false, routes), (0, 0), "the INVITE's Route");
    assert_eq!(judged(in_dialog, WORKER, false, rebuilt), (1, 0), "it holds the dialog");
    assert_eq!(judged(in_dialog, WORKER, true, rebuilt), (0, 1), "the dialog ended");
    assert_eq!(
        judged(in_dialog, OTHER_WORKER, true, rebuilt),
        (1, 0),
        "it sent the re-INVITE itself"
    );
    assert_eq!(judged(dialling, WORKER, false, rebuilt), (0, 1), "it holds nothing of the INVITE");
    assert_eq!(judged(dialling, OTHER_WORKER, false, rebuilt), (1, 0), "it sent the INVITE itself");
}

/// The table, not the strikes, orders the rows.
#[test]
fn the_first_row_in_table_order_takes_a_finding() {
    let acceptance = opened(&["W-split-cseq", "W-split-two-byes"], 0);
    let capture = CaptureIndex::new(vec![
        entry(1, request("BYE", 4, "z9hG4bK-a")),
        entry(2, request("BYE", 4, "z9hG4bK-b")),
        entry(3, request("INFO", 4, "z9hG4bK-c")),
    ]);
    let rule = crate::RULE_CSEQ_IN_DIALOG_ORDER;
    assert_eq!(acceptance.accepts(rule, Some(2), &capture), Some("W-split-two-byes"));
    assert_eq!(acceptance.accepts(rule, Some(3), &capture), Some("W-split-cseq"));
}

#[test]
fn a_window_takes_only_what_its_row_admits_and_from_the_strike_on() {
    let acceptance = opened(&["W-split-two-byes"], 1);
    let capture = CaptureIndex::new(vec![
        entry(1, request("BYE", 4, "z9hG4bK-a")),
        entry(2, request("INFO", 4, "z9hG4bK-b")),
        entry(3, request("BYE", 4, "z9hG4bK-c")),
    ]);
    let rule = crate::RULE_CSEQ_IN_DIALOG_ORDER;
    assert_eq!(acceptance.accepts(rule, Some(1), &capture), None, "before the strike");
    assert_eq!(acceptance.accepts(rule, Some(2), &capture), None, "not a BYE");
    assert_eq!(acceptance.accepts(rule, Some(3), &capture), Some("W-split-two-byes"));
    assert_eq!(acceptance.accepts("other-rule", Some(3), &capture), None);
}

#[test]
fn a_once_per_dialog_row_takes_the_first_request_of_a_dialog() {
    let acceptance = opened(&["W-kill-cseq"], 0);
    let capture = CaptureIndex::new(vec![
        entry(1, request("INFO", 4, "z9hG4bK-a")),
        entry(2, request("INFO", 4, "z9hG4bK-b")),
        entry(3, request("UPDATE", 5, "z9hG4bK-c")),
    ]);
    let rule = crate::RULE_CSEQ_IN_DIALOG_ORDER;
    let mut per_dialog = DialogRequests::default();
    let mut take = |i| acceptance.taker(rule, Some(i), &capture, &mut per_dialog);
    assert_eq!(take(1), Some("W-kill-cseq"));
    assert_eq!(take(2), Some("W-kill-cseq"), "a copy of the same request");
    assert_eq!(take(3), None, "a second request of the dialog");
}

/// A stall's split row and its kill's row both take a CANCEL of an answered INVITE once
/// per dialog: together, still once.
#[test]
fn two_once_per_dialog_rows_of_one_rule_take_one_request_of_a_dialog() {
    let acceptance = opened(&["W-split-cancel-answered", "W-kill-cancel-answered"], 0);
    let answered = |cseq| {
        format!(
            "SIP/2.0 200 OK\r\nContact: <sip:fixture@192.0.2.98>\r\nVia: SIP/2.0/UDP 127.0.0.1:5080;branch=z9hG4bK-i{cseq}\r\n\
             From: <sip:a@x>;tag=a\r\nTo: <sip:b@x>;tag=b\r\nCall-ID: c1\r\n\
             CSeq: {cseq} INVITE\r\nContent-Length: 0\r\n\r\n"
        )
    };
    let capture = CaptureIndex::new(vec![
        entry(1, answered(2)),
        entry(2, answered(3)),
        entry(3, request("CANCEL", 2, "z9hG4bK-c2")),
        entry(4, request("CANCEL", 3, "z9hG4bK-c3")),
    ]);
    let rule = crate::RULE_NO_CANCEL_AFTER_FINAL;
    let mut per_dialog = DialogRequests::default();
    let mut take = |i| acceptance.taker(rule, Some(i), &capture, &mut per_dialog);
    assert_eq!(take(3), Some("W-split-cancel-answered"));
    assert_eq!(take(4), None, "the dialog's second CANCEL, whichever row would take it");
}

#[test]
fn a_row_that_closes_when_its_incident_is_over_takes_nothing_after() {
    let mut acceptance = opened(&["T-lag-copy-acts", "W-split-two-byes"], 0);
    acceptance.close_over(2);
    let capture = CaptureIndex::new(vec![
        entry(1, request("BYE", 4, "z9hG4bK-a")),
        entry(2, request("CANCEL", 1, "z9hG4bK-b")),
        entry(3, request("CANCEL", 1, "z9hG4bK-c")),
        entry(4, request("BYE", 4, "z9hG4bK-d")),
    ]);
    let rule = crate::RULE_NO_CANCEL_AFTER_FINAL;
    assert_eq!(acceptance.accepts(rule, Some(2), &capture), Some("T-lag-copy-acts"));
    assert_eq!(acceptance.accepts(rule, Some(3), &capture), None, "closed when over");
    let cseq = crate::RULE_CSEQ_IN_DIALOG_ORDER;
    assert_eq!(acceptance.accepts(cseq, Some(4), &capture), Some("W-split-two-byes"));
}

/// A request nobody read explains the gap its taker sees only in a run whose connections
/// may be cut, and only the numbers it covers.
#[test]
fn a_request_lost_with_its_connection_explains_the_gap_it_leaves() {
    let request = |cseq: u32| request("INFO", cseq, &format!("z9hG4bK-{cseq}"));
    let both = |cseq: u32, seq: u64| {
        [sent(request(cseq), CALLER, seq), taken_at(CALLER, request(cseq), PROXY, seq + 1)]
    };
    let gates = |acceptance: &RfcAcceptance, last: u32| {
        let mut events = both(2, 1).to_vec();
        events.push(sent(request(3), CALLER, 3));
        events.extend(both(last, 4));
        let events = acceptance.with_what_is_lost(events);
        let view = AuditedEvents::of(events, HashSet::from([PROXY.to_string()]), &[]);
        let (run, owners) = (ServingChanges::default(), OwnerFacts::default());
        let out = acceptance.partition(&view, |_| true, run, &owners);
        out.gating.iter().any(|(rule, ..)| rule == "cseq-in-dialog-order")
    };
    let acceptance = RfcAcceptance::default();
    assert!(gates(&acceptance, 4), "nothing is lost in this run");
    acceptance.excuse_what_connections_lose(3..=3);
    assert!(!gates(&acceptance, 4), "the request between was lost");
    assert!(gates(&acceptance, 5), "nobody sent the fourth");
    let later = RfcAcceptance::default();
    later.excuse_what_connections_lose(4..=9);
    assert!(gates(&later, 4), "no connection was lost yet");
}

/// A refusal that nobody at an address two proxies share read draws no ACK, in a run whose
/// connections may be cut.
#[test]
fn a_refusal_lost_with_its_connection_owes_no_ack() {
    let invite = request("INVITE", 1, "z9hG4bK-i").replace("<sip:b@x>;tag=b", "<sip:b@x>");
    let refusal = invite.replacen(invite.lines().next().unwrap(), "SIP/2.0 487 Terminated", 1);
    let events = || {
        let mut at_the_first = sent(invite.clone(), CALLER, 1);
        at_the_first.event.rename_bind(&format!("{PROXY}#A"));
        let refusal = refusal.clone();
        vec![
            at_the_first,
            taken_at(CALLER, invite.clone(), PROXY, 2),
            sent_at(CALLER, refusal, PROXY, 3),
        ]
    };
    let gates = |acceptance: &RfcAcceptance| {
        let events = acceptance.with_what_is_lost(events());
        let view = AuditedEvents::of(events, HashSet::from([format!("{PROXY}#A")]), &[]);
        let (run, owners) = (ServingChanges::default(), OwnerFacts::default());
        let out = acceptance.partition(&view, |bind| bind != CALLER, run, &owners);
        out.gating.iter().any(|(rule, ..)| rule == "unacked-invite-non-2xx-final")
    };
    let acceptance = RfcAcceptance::default();
    assert!(gates(&acceptance), "nothing is lost in this run");
    acceptance.excuse_what_connections_lose(3..=3);
    assert!(!gates(&acceptance));
}
