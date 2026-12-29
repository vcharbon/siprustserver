//! Which of a side's in-dialog requests a BYE leaves unanswered through no
//! fault of the peer: a re-INVITE whose 2xx the loss model dropped, the BYE
//! coming before the 2xx was due again (RFC 3261 §13.3.1.4).

use std::time::Duration;

use sip_clock::Clock;

use crate::mux::{Datagram, Dir, Side};
use crate::outcome::wire::tests::{feed, msg};
use crate::outcome::wire::CallWire;

/// What reaches a side after its in-dialog request, and when, in ms.
type Arrivals = &'static [(u64, Arrival)];

#[derive(Debug, Clone, Copy)]
enum Arrival {
    /// A final to the request, dropped by the loss model on its way.
    Lost(&'static str),
    /// The peer's BYE.
    Bye,
}
use Arrival::{Bye, Lost};

/// The methods of the requests `side` left unanswered: `method`, which it
/// sent on its answered dialog, then `arrivals`.
async fn left_unanswered(side: Side<'_>, method: &str, arrivals: Arrivals) -> Vec<String> {
    let wire = CallWire::new(Clock::test_at(0));
    let (sends, takes) = match side {
        Side::Caller => (Dir::Out, Dir::In),
        Side::Leg(_) => (Dir::In, Dir::Out),
    };
    let (invite, ok, ack) = ("INVITE sip:b@h SIP/2.0", "SIP/2.0 200 OK", "ACK sip:b@h SIP/2.0");
    let request = msg(&format!("{method} sip:b@h SIP/2.0"), "c1", &format!("7 {method}"), "t1", "");
    feed(
        &wire,
        &[
            (side, sends, msg(invite, "c1", "1 INVITE", "", "")),
            (side, takes, msg(ok, "c1", "1 INVITE", "t1", "")),
            (side, sends, msg(ack, "c1", "1 ACK", "t1", "")),
            (side, Dir::Out, request),
        ],
    );
    let mut now = 0;
    for &(at, arrival) in arrivals {
        tokio::time::advance(Duration::from_millis(at - now)).await;
        now = at;
        match arrival {
            Lost(status) => {
                let raw = msg(status, "c1", &format!("7 {method}"), "t1", "");
                wire.lost(side, Dir::In, &Datagram::sniff(&raw));
            }
            Bye => {
                let bye = msg("BYE sip:b@h SIP/2.0", "c1", "2 BYE", "t1", "");
                feed(&wire, &[(side, Dir::In, bye)]);
            }
        }
    }
    let facts = wire.facts();
    let left = match side {
        Side::Caller => facts.unanswered(),
        Side::Leg(_) => facts.legs[0].unanswered(),
    };
    left.into_iter().map(|f| f.method).collect()
}

/// The 2xx to a re-INVITE goes again T1 after its first copy, then at
/// intervals that double, until its ACK: a BYE before the next copy was due
/// explains that none followed the lost ones. Nothing else does: a peer that
/// stayed up past that instant, a request whose 2xx was not lost, a refusal,
/// which goes again until its ACK whatever the dialog does (§17.2.1), or a
/// request other than an INVITE, which its sender re-sends (§17.1.2.2).
#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_bye_before_the_lost_2xx_goes_again_explains_an_unanswered_reinvite() {
    const OK: &str = "SIP/2.0 200 OK";
    let cases: [(&str, &str, Arrivals, bool); 9] = [
        ("the BYE beside the lost 2xx", "INVITE", &[(5, Lost(OK)), (5, Bye)], true),
        ("before the second copy", "INVITE", &[(5, Lost(OK)), (450, Bye)], true),
        ("before the third", "INVITE", &[(5, Lost(OK)), (505, Lost(OK)), (1_450, Bye)], true),
        ("past the second copy", "INVITE", &[(5, Lost(OK)), (600, Bye)], false),
        ("past the third", "INVITE", &[(5, Lost(OK)), (505, Lost(OK)), (1_600, Bye)], false),
        ("no BYE", "INVITE", &[(5, Lost(OK))], false),
        ("nothing lost", "INVITE", &[(5, Bye)], false),
        ("a lost 487", "INVITE", &[(5, Lost("SIP/2.0 487 Terminated")), (5, Bye)], false),
        ("a lost 200 to an INFO", "INFO", &[(5, Lost(OK)), (5, Bye)], false),
    ];
    for side in [Side::Caller, Side::Leg("callee")] {
        for (case, method, arrivals, explained) in cases {
            let left = left_unanswered(side, method, arrivals).await;
            let want: &[&str] = if explained { &[] } else { &[method] };
            assert_eq!(left, want, "{side:?}: {case}");
        }
    }
}
