use pivot_schema::bundle::VerdictStatus;
use sip_message::CustomParser;

use super::*;

const LEG: &str = "A";

fn message(seq: u64, dir: Dir, at_us: u64, step: Option<&str>, line: &str) -> RecordedMessage {
    let wire = format!("{line}\r\n\r\n").into_bytes();
    RecordedMessage::new(seq, dir, at_us, step.map(str::to_string), wire, &CustomParser::built())
}

/// The caller's INVITE at 1 s, its 200 at 2 s, and a BYE that came at 4 s.
fn ladders() -> Ladders {
    let leg = vec![
        message(1, Dir::Out, 1_000_000, Some("s1"), "INVITE sip:5550100@192.0.2.9 SIP/2.0"),
        message(2, Dir::In, 2_000_000, Some("s2"), "SIP/2.0 200 OK"),
        message(3, Dir::In, 4_000_000, None, "BYE sip:5550101@192.0.2.1 SIP/2.0"),
    ];
    BTreeMap::from([(LEG.to_string(), leg)])
}

fn failed(failures: Vec<Failure>) -> RunVerdict {
    let verdict = serde_json::json!({ "case": "one", "lane": "hosted", "status": "ok" });
    let mut verdict: RunVerdict = serde_json::from_value(verdict).expect("a verdict");
    for failure in failures {
        verdict.fail(failure);
    }
    assert_eq!(verdict.status, VerdictStatus::Failed);
    verdict
}

fn timed_out() -> Failure {
    let (step, gated_on) = ("s4".to_string(), "200 to BYE".to_string());
    Failure::ExpectTimedOut { step, leg: LEG.into(), gated_on, within_ms: 32_000 }
}

fn late(step: &str) -> Failure {
    let (declared_ms, observed_ms, tolerance_ms) = (0, 900, 100);
    let (step, leg) = (step.to_string(), LEG.to_string());
    Failure::TimingOutOfTolerance { step, leg, declared_ms, observed_ms, tolerance_ms }
}

fn of_the_sources() -> Failure {
    let [field, op, expected, observed] = ["request.source", "eq", "a", "b"].map(str::to_string);
    Failure::CheckFailed { site: sources::SITE.into(), field, op, expected, observed }
}

#[test]
fn what_the_system_did_wrong_before_the_message_stays_its_own() {
    let bye = Arrived::Request { method: "BYE".into(), cseq: 2 };
    let hung_up =
        || Failure::UnexpectedDatagram { leg: LEG.into(), arrived: bye.clone(), detail: None };
    for (failures, at_s, is_its_own, what) in [
        (vec![timed_out()], 3, false, "an answer that never came"),
        (vec![late("s2"), timed_out()], 3, true, "a late 200 before the message"),
        (vec![late("s2"), timed_out()], 1, false, "a 200 late after it"),
        (vec![hung_up()], 3, false, "a BYE after it"),
        (vec![hung_up()], 5, true, "a BYE before it"),
        (vec![timed_out(), of_the_sources()], 3, true, "a request from another side"),
    ] {
        let verdict = failed(failures);
        assert_eq!(is_the_system_s(&verdict, &ladders(), at_s * 1_000_000), is_its_own, "{what}");
    }
}

/// A rule broken before the message is the system's, one broken after it may not be.
#[test]
fn a_finding_on_a_message_before_it_stays_the_system_s() {
    let finding = |gating: bool, seq: u64| {
        let finding = serde_json::json!({
            "rule": "cseq-in-dialog-order", "lane": "a", "detail": "d", "advisory": false,
            "gating": gating, "offending_message": { "leg": LEG, "seq": seq }
        });
        RunRfcAudit::Audited { findings: vec![serde_json::from_value(finding).expect("one")] }
    };
    for (audit, is_excused) in
        [(finding(true, 2), false), (finding(false, 2), true), (finding(true, 3), true)]
    {
        let why = crate::Failure::Environment("no connection".into());
        let cut_off = CutOff { why, at_us: 3_000_000 };
        assert_eq!(cut_off.environment(&audit, &ladders()).is_some(), is_excused, "{audit:?}");
    }
}

const PARTY: &str = "192.0.2.20:5070";
const SYSTEM: &str = "192.0.2.1:5060";

fn sent(sent_ms: u64, line: &str) -> RecordedSipEntry {
    RecordedSipEntry {
        seq: 1,
        to_lane: None,
        from: PARTY.parse().expect("an address"),
        to: SYSTEM.parse().expect("an address"),
        raw: format!("{line}\r\n\r\n").into_bytes(),
        sent_ms,
        received_ms: None,
        delivered: true,
        recv_note: None,
        reemit: None,
        from_lane: Some(PARTY.to_string()),
    }
}

/// A party whose system goes away one second in and is back three seconds later. What it
/// sent between excuses its cell where a step states it and nothing went wrong before; one
/// the close sends excuses nothing. A message its endpoint gave back never left, however
/// soon the connection was there again.
#[tokio::test(start_paused = true)]
async fn a_scripted_message_with_no_connection_excuses_its_cell_and_a_close_does_not() {
    use crate::lanes::parties::PartySpec;
    use sip_net::{BindStreamOpts, BindUdpOpts, SignalingNetwork};
    use std::sync::Arc;
    use tokio::time::{sleep, Duration};

    let sim = Arc::new(sip_net_testkit::SimulatedSignalingNetwork::new(1));
    let party = serde_json::json!({ "address": PARTY, "transport": "tcp", "outsides": [SYSTEM] });
    let party: PartySpec = serde_json::from_value(party).expect("a party");
    let clock = sip_clock::Clock::test_at(0);
    let parties = Parties::over(sim.clone(), &[party], &clock).expect("taken");
    let system = || async {
        let opts = BindStreamOpts::new(BindUdpOpts::new(SYSTEM.parse().expect("one"), 64));
        let opts = opts.secured_by(Arc::new(sip_net_testkit::PeersByAddress));
        sim.bind_stream(opts).await.expect("binds")
    };
    let up = system().await;
    let at = BindUdpOpts::new(PARTY.parse().expect("an address"), 64);
    let bound = parties.fabric().bind_udp(at).await.expect("binds");
    sleep(Duration::from_secs(1)).await;
    drop(up);
    sleep(Duration::from_secs(1)).await;
    let given_back = "OPTIONS sip:5550100@192.0.2.1 SIP/2.0";
    let bytes = format!("{given_back}\r\n\r\n");
    let _ = bound.send_to(bytes.as_bytes(), SYSTEM.parse().expect("one")).await;
    sleep(Duration::from_secs(2)).await;
    let _back = system().await;
    sleep(Duration::from_secs(3)).await;

    let invite = "INVITE sip:5550100@192.0.2.9 SIP/2.0";
    let of = |step, sent_ms, failures| {
        let ladder = vec![
            message(1, Dir::Out, 3_000, step, invite),
            message(2, Dir::In, 2_000, Some("s2"), "SIP/2.0 200 OK"),
        ];
        let ladders = BTreeMap::from([(LEG.to_string(), ladder)]);
        CutOff::of(&parties, &[sent(sent_ms, invite)], &ladders, &failed(failures)).is_some()
    };
    assert!(of(Some("s1"), 2_000, vec![timed_out()]), "a step's, as it had none");
    assert!(!of(Some("s1"), 500, vec![timed_out()]), "a step's, on a connection that was up");
    assert!(!of(None, 2_000, vec![timed_out()]), "the close's");
    assert!(!of(Some("s1"), 2_000, vec![late("s2"), timed_out()]), "a fault came first");

    let [lost] = &parties.fabric().log().losses()[..] else { panic!("one end") };
    let again = lost.at_ms + lost.again_after_ms.expect("open again");
    let just_before = u64::try_from(again - 10).expect("a time");
    let just_before = |line| parties.had_none_for(&sent(just_before, line)).is_some();
    assert!(just_before(given_back), "it never left");
    assert!(!just_before(invite), "it waited a moment");
}
