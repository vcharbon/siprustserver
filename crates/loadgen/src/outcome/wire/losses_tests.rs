//! A refusal a UA gave a request the call's losses explain, read against the
//! failure of another side's request it may have been relayed into: the
//! refusal's place is where it left the UA, from the call's loss-fact store.

use std::sync::{Arc, Mutex};

use rfc_rules::loss::Fate;
use scenario_harness::dialogs::{DialogJudge, LossVantage, Sender};
use scenario_harness::LossRefusal;
use sip_clock::Clock;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

use crate::loss_store::LossStore;
use crate::mux::{CopyTap, Datagram, Dir, Side};
use crate::outcome::wire::tests::{lane, msg, side_tap, sut};
use crate::outcome::wire::CallWire;

/// One datagram of the call: the side it crosses, how, and its bytes.
enum Hop {
    /// The side sends it, delivered.
    Sent,
    /// It reaches the side.
    Taken,
    /// The loss model drops it on its way to the side.
    Lost,
}

fn parsed(raw: &[u8]) -> SipMessage {
    CustomParser::new().parse(raw).expect("a well-formed message")
}

/// Tell `events` to the call's wire tap and its store, as a mux endpoint
/// tells them, the callee's dialog judge sighting what the callee takes and
/// noting what it sends before it leaves.
fn tell(
    store: &LossStore,
    wire: &CallWire,
    judge: &DialogJudge,
    events: &[(Side<'_>, Hop, Vec<u8>)],
) {
    let tap = side_tap(wire);
    for (side, hop, raw) in events {
        let (lane, d) = (lane(*side), Datagram::sniff(raw));
        let judged = matches!(side, Side::Leg(_));
        match hop {
            Hop::Sent => {
                if judged {
                    judge.note_sent(&parsed(raw));
                }
                tap(*side, Dir::Out, &d);
                store.sent(&lane, &d, sut(), Fate::Delivered);
            }
            Hop::Taken => {
                store.arrived(&lane, &d, sut());
                tap(*side, Dir::In, &d);
                let place = store.received(&lane, &d, sut(), Fate::Delivered);
                if judged {
                    judge.sight(&parsed(raw), Sender { addr: sut(), place });
                }
            }
            Hop::Lost => {
                store.received(&lane, &d, sut(), Fate::Lost);
            }
        }
    }
}

/// The caller's INFO numbered 2 leaves at place 4; the SUT's copy toward
/// the callee is lost at 5; the SUT's BYE ends the callee's dialog; the
/// INFO's re-send reaches the callee at 8, a crossing its loss explains.
/// The SUT's own 481 reaches the caller at 10 and the callee's 481 leaves
/// at 11, after it: the callee's refusal stands at 11 and excuses nothing,
/// and the caller's 481 stays a failure.
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_refusal_that_left_after_the_failure_arrived_excuses_nothing() {
    let (caller, callee) = (Side::Caller, Side::Leg("callee"));
    const HEADERS: &str = "Max-Forwards: 70\r\nContact: <sip:q@192.0.2.2:5070>\r\n";
    let to_callee = |first: &str, cseq: &str| msg(first, "b12", cseq, "q1", HEADERS);
    let events = [
        (caller, Hop::Sent, msg("INVITE sip:b@h SIP/2.0", "c12", "1 INVITE", "", "")),
        (caller, Hop::Taken, msg("SIP/2.0 200 OK", "c12", "1 INVITE", "t1", "")),
        (callee, Hop::Taken, msg("INVITE sip:q@h SIP/2.0", "b12", "1 INVITE", "", HEADERS)),
        (callee, Hop::Sent, to_callee("SIP/2.0 200 OK", "1 INVITE")),
        (caller, Hop::Sent, msg("INFO sip:b@h SIP/2.0", "c12", "2 INFO", "t1", "")),
        (callee, Hop::Lost, to_callee("INFO sip:q@h SIP/2.0", "2 INFO")),
        (callee, Hop::Taken, to_callee("BYE sip:q@h SIP/2.0", "3 BYE")),
        (callee, Hop::Sent, to_callee("SIP/2.0 200 OK", "3 BYE")),
        (callee, Hop::Taken, to_callee("INFO sip:q@h SIP/2.0", "2 INFO")),
        (caller, Hop::Lost, msg("SIP/2.0 200 OK", "x12", "1 OPTIONS", "t1", "")),
        (caller, Hop::Taken, msg("SIP/2.0 481 No Dialog", "c12", "2 INFO", "t1", "")),
        (callee, Hop::Sent, to_callee("SIP/2.0 481 No Dialog", "2 INFO")),
    ];
    let wire = CallWire::new(Clock::test_at(0));
    let store = LossStore::new(true, Some(wire.clone()));
    let judge = DialogJudge::harnessed("callee", Arc::new(Mutex::new(Vec::new())));
    let vantage = LossVantage::new("192.0.2.2:5070".parse().unwrap(), store.clone());
    judge.explain_losses(vantage, store.ahead_of_final());
    tell(&store, &wire, &judge, &events);

    let refusals: Vec<LossRefusal> = judge
        .loss_refusals()
        .into_iter()
        .map(|(v, explained, placed)| {
            let code = v.kind.refusal().expect("a refusal").0;
            LossRefusal { leg: Some("callee".into()), method: v.method, code, explained, placed }
        })
        .collect();
    let placed: Vec<_> = refusals.iter().map(|r| (r.method.as_str(), r.code, r.placed)).collect();
    assert_eq!(placed, [("INFO", 481, 11)]);
    wire.excuse(&refusals);
    let f = wire.facts();
    let failed: Vec<_> = f.failures.iter().map(|w| (w.method.as_str(), w.code)).collect();
    assert_eq!(failed, [("INFO", Some(481))]);
}
