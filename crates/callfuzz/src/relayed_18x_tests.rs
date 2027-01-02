//! The 18x of calls written by hand: a system at port 5080 between the caller,
//! at 5060, and two destinations, at 5070 and 5090, 10 ms away from each.

use super::*;
use crate::out::Fault;

const TRANSIT_MS: u64 = 10;

/// One datagram: when, the party, whether the system sent it, its start line,
/// its CSeq method and what the network did to it. Each party's INVITE
/// transaction has a branch of its own, its CANCEL's too.
type Line = (u64, &'static str, bool, &'static str, &'static str, Option<Fault>);

fn sut() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 5080))
}

fn datagram(&(t_ms, leg, by_sut, start, method, fault): &Line) -> Datagram {
    let port = match leg {
        "bob" => 5070,
        "bob2" => 5090,
        _ => 5060,
    };
    let party = SocketAddr::from(([127, 0, 0, 1], port));
    let (src, dst) = if by_sut { (sut(), party) } else { (party, sut()) };
    let raw = format!(
        "{start}\r\nVia: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK-{leg}\r\n\
         From: <sip:15550199@example.com>;tag=a\r\nTo: <sip:15550100@example.com>\r\n\
         Call-ID: c-{leg}\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
    );
    Datagram { t_ms, leg: leg.into(), src, dst, fault, raw: raw.into_bytes() }
}

/// The call of `lines` behind its two INVITEs, its system asked for `asked`.
fn judged(lines: &[Line], asked: Asked) -> Relayed {
    let sent: Vec<Datagram> = INVITED.iter().chain(lines).map(datagram).collect();
    judge(&sent, sut(), TRANSIT_MS, asked)
}

/// The call of `lines`, each of its 18x asked for.
fn call(lines: &[Line]) -> Relayed {
    judged(lines, Asked::Each)
}

/// The clause and the instant of each finding.
fn named(found: &[Finding]) -> Vec<(&str, Option<u64>)> {
    found.iter().map(|f| (f.clause.as_str(), f.at_ms)).collect()
}

const INVITE: &str = "INVITE sip:15550100@example.com SIP/2.0";
const CANCEL: &str = "CANCEL sip:15550100@example.com SIP/2.0";
const RINGING: &str = "SIP/2.0 180 Ringing";
const QUEUED: &str = "SIP/2.0 182 Queued";
const PROGRESS: &str = "SIP/2.0 183 Session Progress";
const RELIABLE: &str = "SIP/2.0 183 Session Progress\r\nRequire: 100rel\r\nRSeq: 1";
const OK: &str = "SIP/2.0 200 OK";
const BUSY: &str = "SIP/2.0 486 Busy Here";
const CANCELLED: &str = "SIP/2.0 487 Request Terminated";

const DROPPED: Option<Fault> = Some(Fault::Dropped);
const LATE: Option<Fault> = Some(Fault::Late);

const INVITED: [Line; 2] =
    [(0, "alice", false, INVITE, "INVITE", None), (10, "bob", true, INVITE, "INVITE", None)];

/// A datagram of the call lost ahead of its 18x.
const LOSS: Line = lost_at(15);

/// A datagram of the call lost at `t_ms`.
const fn lost_at(t_ms: u64) -> Line {
    (t_ms, "alice", false, "INFO sip:b SIP/2.0", "INFO", DROPPED)
}

/// A call that lost a datagram, its one unreliable 18x relayed or not.
fn lossy(relayed: bool) -> Relayed {
    let mut lines = vec![(20, "bob", false, RINGING, "INVITE", None), LOSS];
    lines.extend(relayed.then_some((30, "alice", true, RINGING, "INVITE", None)));
    call(&lines)
}

/// Every 18x relayed, a 100 kept by the system, a repeat relayed or not.
#[test]
fn a_call_whose_18x_are_relayed_passes() {
    let relayed = call(&[
        (20, "bob", false, "SIP/2.0 100 Trying", "INVITE", None),
        (30, "bob", false, RINGING, "INVITE", None),
        (40, "alice", true, RINGING, "INVITE", None),
        (50, "bob", false, RELIABLE, "INVITE", None),
        (60, "alice", true, RELIABLE, "INVITE", None),
        (70, "bob", false, RINGING, "INVITE", None),
        (90, "bob", false, OK, "INVITE", None),
        (100, "alice", true, OK, "INVITE", None),
    ]);
    assert_eq!((relayed.owed, relayed.breaches), (2, vec![]));
}

/// On a call that lost nothing, one 18x the system kept is a finding of that
/// call naming it, be it between two it relayed or of a status of its own.
#[test]
fn a_swallowed_18x_is_found_on_a_clean_call() {
    let lines: [Line; 6] = [
        (20, "bob", false, RINGING, "INVITE", None),
        (30, "alice", true, RINGING, "INVITE", None),
        (40, "bob", false, PROGRESS, "INVITE", None),
        (50, "bob", false, QUEUED, "INVITE", None),
        (60, "alice", true, QUEUED, "INVITE", None),
        (90, "bob", false, OK, "INVITE", None),
    ];
    let found = call(&lines);
    assert_eq!(named(&found.breaches), [("unrelayed", Some(40))]);
    assert_eq!((found.owed, found.tolerated.owed), (3, 0));
    let observed = found.breaches[0].observed.as_deref().unwrap();
    assert!(observed.contains("183") && observed.contains("bob"), "{observed}");
}

/// Of two 18x alike, the one the system kept is the one named: an 18x is
/// relayed when it comes, not later.
#[test]
fn the_18x_named_is_the_one_kept() {
    let again: &str = "SIP/2.0 180 Ringing\r\nX-Turn: 2";
    let found = call(&[
        (20, "bob", false, RINGING, "INVITE", None),
        (40, "bob", false, again, "INVITE", None),
        (50, "alice", true, again, "INVITE", None),
    ]);
    assert_eq!(named(&found.breaches), [("unrelayed", Some(20))]);
}

/// A reliable 18x the system kept is a finding of its call, whatever the call
/// lost, and never one of the share.
#[test]
fn a_swallowed_reliable_18x_is_found_on_every_network() {
    for loss in [None, Some(LOSS)] {
        let mut lines = vec![
            (20, "bob", false, RELIABLE, "INVITE", None),
            (30, "alice", true, PROGRESS, "INVITE", None),
        ];
        lines.extend(loss);
        let found = call(&lines);
        assert_eq!(named(&found.breaches), [("reliable_unrelayed", Some(20))], "{loss:?}");
        assert_eq!(found.tolerated.missing, [], "{loss:?}");
    }
}

/// A loss excuses the 18x that reach the system after it alone: one sent from
/// the instant the 18x came, at 30, leaves it a finding of its call.
#[test]
fn a_loss_after_the_18x_excuses_nothing() {
    let ringing: Line = (20, "bob", false, RINGING, "INVITE", None);
    for after in [30, 900] {
        let found = call(&[ringing, lost_at(after)]);
        assert_eq!(named(&found.breaches), [("unrelayed", Some(20))], "lost at {after}");
        assert_eq!(found.tolerated.owed, 0, "lost at {after}");
    }
    let excused = call(&[ringing, lost_at(29)]);
    assert_eq!((excused.breaches, excused.tolerated.owed), (vec![], 1));
}

/// Of a system that hides or changes 18x, a caller whose destination rings is
/// owed one, whichever: none at all is a finding of her call, or one of the
/// share behind a loss.
#[test]
fn a_caller_who_hears_no_ringing_is_found_where_18x_are_changed() {
    let rings: [Line; 2] =
        [(20, "bob", false, RELIABLE, "INVITE", None), (40, "bob", false, RINGING, "INVITE", None)];
    let one = |lines: &[Line]| judged(lines, Asked::One);
    let heard = one(&[rings[0], rings[1], (50, "alice", true, RINGING, "INVITE", None)]);
    assert_eq!((heard.owed, heard.breaches), (1, vec![]));
    assert_eq!(named(&one(&rings).breaches), [("no_ringing", Some(20))]);
    let behind_a_loss = one(&[LOSS, rings[1]]);
    assert_eq!(behind_a_loss.breaches, []);
    assert_eq!(named(&behind_a_loss.tolerated.missing), [("no_ringing", Some(40))]);
    let refused = one(&[(20, "bob", false, BUSY, "INVITE", None), rings[1]]);
    assert_eq!((refused.owed, refused.breaches), (0, vec![]));
}

/// Nothing is owed past the destination's own final, the system's CANCEL to it
/// or the caller's final, each by when the 18x comes to the system; one that
/// goes after it excuses nothing.
#[test]
fn an_overtaken_18x_is_not_owed() {
    let ringing: Line = (40, "bob", false, RINGING, "INVITE", None);
    let overtaking: [(Line, Line); 3] = [
        ((40, "bob", false, BUSY, "INVITE", None), (41, "bob", false, BUSY, "INVITE", None)),
        ((50, "bob", true, CANCEL, "CANCEL", None), (51, "bob", true, CANCEL, "CANCEL", None)),
        (
            (50, "alice", true, CANCELLED, "INVITE", None),
            (51, "alice", true, CANCELLED, "INVITE", None),
        ),
    ];
    for (ahead, behind) in overtaking {
        let excused = call(&[ahead, ringing]);
        assert_eq!((excused.owed, excused.breaches), (0, vec![]), "{ahead:?}");
        let owed = call(&[ringing, behind]);
        assert_eq!(named(&owed.breaches), [("unrelayed", Some(40))], "{behind:?}");
    }
}

/// A first destination's final leaves what its second one sends owed.
#[test]
fn the_second_destination_s_18x_is_owed() {
    let found = call(&[
        (20, "bob", false, BUSY, "INVITE", None),
        (30, "bob2", true, INVITE, "INVITE", None),
        (40, "bob2", false, RINGING, "INVITE", None),
    ]);
    assert_eq!(named(&found.breaches), [("unrelayed", Some(40))]);
}

/// The network's own losses are no 18x the system kept: one that never reached
/// it, one it relayed that never reached the caller, one held back on its way
/// to it past what the record tells.
#[test]
fn an_18x_the_network_lost_or_held_is_not_missing() {
    let never_came = call(&[(20, "bob", false, RELIABLE, "INVITE", DROPPED)]);
    assert_eq!((never_came.owed, never_came.breaches), (0, vec![]));
    let lost_past_it = call(&[
        (20, "bob", false, RINGING, "INVITE", None),
        (30, "alice", true, RINGING, "INVITE", DROPPED),
    ]);
    assert_eq!((lost_past_it.owed, lost_past_it.breaches), (1, vec![]));
    assert_eq!(lost_past_it.tolerated.missing, []);
    let held = call(&[(20, "bob", false, RINGING, "INVITE", LATE)]);
    assert_eq!((held.owed, held.breaches), (0, vec![]));
}

/// On a call that lost a datagram, an unreliable 18x the system kept fails the
/// run past both the share and the floor, never the call: each then names its
/// 18x and the run's share. A run of one call, a replay, has no floor.
#[test]
fn the_run_s_share_of_kept_18x_is_what_fails_it() {
    let run = |kept: usize, owed: usize| {
        let mut run = Tolerated::default();
        for n in 0..owed {
            let call = lossy(n >= kept);
            assert_eq!(call.breaches, []);
            run.add(call.tolerated);
        }
        run
    };
    let breaches = |kept: usize, owed: usize| run(kept, owed).breaches(owed as u64);
    assert_eq!(breaches(2, 2), []);
    assert_eq!(breaches(3, 150), []);
    let past = breaches(3, 149);
    assert_eq!(named(&past), [("unrelayed_share", Some(20)); 3]);
    assert!(past[0].observed.as_deref().unwrap().contains("3 of 149"), "{past:?}");
    assert_eq!(named(&breaches(1, 1)), [("unrelayed_share", Some(20))]);
    let line = "3 of 150 un-PRACKed 18x kept by the system, tolerated under 2 %";
    assert_eq!(run(3, 150).line(), line);
}
