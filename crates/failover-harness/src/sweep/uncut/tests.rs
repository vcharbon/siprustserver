//! The comparison with the uncut run: each fold of the closed list, and the
//! bound past which it differs.

use call::{LegDisposition, LegState, TerminationCause};
use sip_net_testkit::Kind;

use super::observed::{Disposition, Seen};
use super::*;

fn seen(kind: Kind, cseq: u32, method: &str, from: &str, to: &str) -> Seen {
    Seen {
        kind,
        call_id: "c1".into(),
        cseq,
        method: method.into(),
        from_tag: from.into(),
        to_tag: to.into(),
        reliable: false,
        ms: 0,
    }
}

/// A request the B2BUA sends a party, from its tag `from`.
fn req(method: &str, cseq: u32, from: &str, to: &str) -> Seen {
    seen(Kind::Request(method.into()), cseq, method, from, to)
}

/// A response to the caller's request of CSeq `cseq` and `method`.
fn resp(status: u16, cseq: u32, method: &str) -> Seen {
    seen(Kind::Response(status), cseq, method, "a", "")
}

fn ended(cause: TerminationCause, b_leg: LegDisposition) -> Disposition {
    Disposition {
        ended: Some(cause),
        a_leg: LegState::Terminated,
        b_legs: vec![(LegState::Terminated, b_leg)],
    }
}

fn bye_ended() -> Disposition {
    ended(TerminationCause::RemoteBye, LegDisposition::Bridged)
}

fn observed(alice: Vec<Seen>, bob: Vec<Seen>, cdrs: &[(&str, Disposition)]) -> Observed {
    let mut o = Observed::default();
    o.parties.insert("alice".into(), alice);
    o.parties.insert("bob".into(), bob);
    for (incarnation, disposition) in cdrs {
        o.cdrs.entry((*incarnation).into()).or_default().push(disposition.clone());
    }
    o
}

fn caller() -> Vec<Seen> {
    vec![
        resp(100, 7, "INVITE"),
        resp(180, 7, "INVITE"),
        resp(200, 7, "INVITE"),
        resp(200, 8, "BYE"),
    ]
}

fn callee(tag: &str, first: u32) -> Vec<Seen> {
    vec![
        req("INVITE", first, tag, ""),
        req("ACK", first, tag, "b"),
        req("BYE", first + 1, tag, "b"),
    ]
}

fn uncut() -> Observed {
    observed(caller(), callee("x", 1), &[("i1", bye_ended())])
}

fn with_bob(bob: Vec<Seen>) -> Observed {
    observed(caller(), bob, &[("i1", bye_ended())])
}

fn differs(cut: &Observed, incident: Incident) -> Vec<String> {
    differences(&uncut(), cut, incident, false)
}

const KILLED: Incident = Incident::PrimaryKilled;
const UNANNOUNCED: Incident = Incident::PrimaryKilledUnannounced;
const REBOOTED: Incident = Incident::PrimaryRebooted;
const SPLIT: Incident = Incident::Split;

#[test]
fn the_uncut_run_is_its_own_match() {
    assert_eq!(differs(&uncut(), Incident::BackupKilled), Vec::<String>::new());
}

/// A survivor that draws its own tag and CSeq start for a request the dead
/// worker never sent compares equal; a tag that changes inside the dialog
/// does not.
#[test]
fn drawn_identifiers_compare_by_first_appearance() {
    assert!(differs(&with_bob(callee("y", 40)), KILLED).is_empty());
    let mut reminted = callee("x", 1);
    reminted[2].from_tag = "z".into();
    let found = differs(&with_bob(reminted), KILLED);
    assert!(found[0].starts_with("bob: requests 2 differ"), "{found:?}");
}

#[test]
fn one_more_trying_per_change_of_serving_node() {
    let mut alice = caller();
    alice.insert(2, resp(100, 7, "INVITE"));
    let cut = observed(alice.clone(), callee("x", 1), &[("i1", bye_ended())]);
    assert!(differs(&cut, KILLED).is_empty());
    assert_eq!(differs(&cut, Incident::BackupKilled).len(), 1, "no change of serving node");
    let unmoved =
        [Incident::ReplicationCut, Incident::ReplicationCutHealed, Incident::ProxiesDisagree];
    for spared in unmoved {
        assert_eq!(differs(&cut, spared).len(), 1, "{spared:?} moves no serving node");
    }
    alice.insert(2, resp(100, 7, "INVITE"));
    let twice = observed(alice, callee("x", 1), &[("i1", bye_ended())]);
    assert_eq!(differs(&twice, KILLED).len(), 1, "two extra 100 for one change");
    assert!(differs(&twice, Incident::PrimaryRebooted).is_empty(), "a reboot changes twice");
}

#[test]
fn a_lost_unreliable_provisional_folds_and_a_reliable_one_does_not() {
    let lost = |i: usize, reliable: bool| {
        let mut uncut = uncut();
        uncut.parties.get_mut("alice").unwrap()[i].reliable = reliable;
        let mut cut = uncut.clone();
        cut.parties.get_mut("alice").unwrap().remove(i);
        differences(&uncut, &cut, KILLED, false)
    };
    assert!(lost(0, false).is_empty(), "a lost 100");
    assert!(lost(1, false).is_empty(), "a lost 180");
    assert_eq!(lost(1, true).len(), 1, "a reliable 180 is never lost");
    assert_eq!(lost(2, false).len(), 1, "a final is never lost");
}

/// What only losing the serving worker adds, a request sent again, an ACK
/// delivered late and an unreliable provisional missing, a call that kept its
/// serving worker never sees.
#[test]
fn a_call_that_kept_its_serving_worker_sees_nothing_of_its_loss() {
    let mut again = callee("x", 1);
    again.insert(1, req("INVITE", 1, "x", ""));
    let uncut_bob = || {
        let mut bob = callee("x", 1);
        bob.insert(2, req("INFO", 2, "x", "b"));
        bob[3].cseq = 3;
        bob
    };
    let mut late = uncut_bob();
    late.swap(1, 2);
    let mut no_180 = uncut();
    no_180.parties.get_mut("alice").unwrap().remove(1);
    for kept in [
        Incident::BackupKilled,
        Incident::ReplicationCut,
        Incident::ReplicationCutHealed,
        Incident::ProxiesDisagree,
    ] {
        assert_eq!(differs(&with_bob(again.clone()), kept).len(), 1, "{kept:?}: sent again");
        let late_ack = differences(&with_bob(uncut_bob()), &with_bob(late.clone()), kept, false);
        assert_eq!(late_ack.len(), 1, "{kept:?}: a late ACK");
        assert_eq!(differs(&no_180, kept).len(), 1, "{kept:?}: a lost 180");
    }
}

/// The backup of a primary that stops on purpose repeats the ACK and one other request
/// its copy holds, once each and before the call's BYE unless it is that BYE: nothing else is
/// excused, no worker being lost.
#[test]
fn a_planned_stop_repeats_the_ack_and_one_request_and_adds_nothing_else() {
    let ack = || req("ACK", 1, "x", "b");
    let with = |at: usize, seen: Seen| {
        let mut bob = callee("x", 1);
        bob.insert(at, seen);
        with_bob(bob)
    };
    for stopped in [Incident::PrimaryStopped, Incident::PrimaryStoppedAtOnce] {
        assert_eq!(differs(&with(2, ack()), stopped), Vec::<String>::new());
        assert_eq!(differs(&with(3, ack()), stopped).len(), 1, "after the BYE");
        assert_eq!(differs(&with(1, req("INVITE", 1, "x", "")), stopped), Vec::<String>::new());
        assert_eq!(differs(&with(3, req("BYE", 2, "x", "b")), stopped), Vec::<String>::new());
        let mut twice = callee("x", 1);
        twice.insert(2, ack());
        twice.insert(1, req("INVITE", 1, "x", ""));
        assert_eq!(differs(&with_bob(twice.clone()), stopped), Vec::<String>::new());
        twice.push(req("BYE", 2, "x", "b"));
        assert_eq!(differs(&with_bob(twice), stopped).len(), 1, "two requests repeated");
        let to_bob = |method: &str, cseq| req(method, cseq, "x", "b");
        let mut talked = callee("x", 1);
        talked.splice(2.., [to_bob("INFO", 2), to_bob("INVITE", 3), to_bob("ACK", 3)]);
        talked.push(to_bob("BYE", 4));
        let repeating = |request: Seen| {
            let mut again = talked.clone();
            again.insert(5, request);
            differences(&with_bob(talked.clone()), &with_bob(again), stopped, false)
        };
        assert_eq!(repeating(to_bob("INVITE", 3)), Vec::<String>::new());
        assert_eq!(repeating(to_bob("ACK", 3)), Vec::<String>::new());
        assert_eq!(repeating(to_bob("INFO", 2)).len(), 1, "a request before the last");
        assert_eq!(repeating(ack()).len(), 1, "an ACK before the last");
        let invite = || req("INVITE", 1, "x", "");
        let cancelled = vec![invite(), req("CANCEL", 1, "x", ""), req("ACK", 1, "x", "b")];
        let mut again = cancelled.clone();
        again.insert(2, invite());
        let found = differences(&with_bob(cancelled), &with_bob(again), stopped, false);
        assert_eq!(found, Vec::<String>::new(), "an INVITE cancelled and not answered yet");
        let mut trying = uncut();
        trying.parties.get_mut("alice").unwrap().insert(1, resp(100, 7, "INVITE"));
        assert_eq!(differs(&trying, stopped).len(), 1, "a second 100");
        let mut no_180 = uncut();
        no_180.parties.get_mut("alice").unwrap().remove(1);
        assert_eq!(differs(&no_180, stopped).len(), 1, "a lost 180");
    }
}

/// The answers of two transactions in either order compare equal; a
/// transaction's own answers keep their order.
#[test]
fn answers_compare_by_transaction() {
    let mut alice = caller();
    alice.swap(2, 3);
    assert!(differs(&observed(alice, callee("x", 1), &[("i1", bye_ended())]), KILLED).is_empty());
    let mut alice = caller();
    alice.swap(1, 2);
    assert_eq!(differs(&observed(alice, callee("x", 1), &[("i1", bye_ended())]), KILLED).len(), 1);
}

/// Each request may be sent again once, before its call's BYE unless it is
/// that BYE; a third copy, or a copy after the BYE, differs.
#[test]
fn a_request_is_sent_again_once_before_the_end() {
    let mut bob = callee("x", 1);
    bob.insert(1, req("INVITE", 1, "x", ""));
    bob.push(req("BYE", 2, "x", "b"));
    assert!(differs(&with_bob(bob.clone()), KILLED).is_empty(), "the INVITE and the BYE again");
    let mut third = bob.clone();
    third.insert(1, req("INVITE", 1, "x", ""));
    assert_eq!(differs(&with_bob(third), KILLED).len(), 1, "a third INVITE");
    let mut after_the_end = callee("x", 1);
    after_the_end.push(req("INVITE", 1, "x", ""));
    assert_eq!(differs(&with_bob(after_the_end), KILLED).len(), 1, "the INVITE after the BYE");
}

/// An ACK may come later, drawn by the 2xx's retransmission; it must come,
/// and no other request moves.
#[test]
fn an_ack_may_come_late_but_must_come() {
    let info = |bob: &mut Vec<Seen>| bob.insert(2, req("INFO", 2, "x", "b"));
    let mut uncut_bob = callee("x", 1);
    info(&mut uncut_bob);
    uncut_bob[3].cseq = 3;
    let uncut = with_bob(uncut_bob.clone());
    let mut late = uncut_bob.clone();
    late.swap(1, 2);
    assert!(
        differences(&uncut, &with_bob(late), KILLED, false).is_empty(),
        "the ACK after the INFO"
    );
    let mut never = uncut_bob.clone();
    never.remove(1);
    let found = differences(&uncut, &with_bob(never), KILLED, false);
    assert!(found[0].contains("never delivered"), "{found:?}");
    let mut moved = uncut_bob;
    moved.swap(2, 3);
    assert_eq!(
        differences(&uncut, &with_bob(moved), KILLED, false).len(),
        1,
        "the BYE before the INFO"
    );
}

/// A dialog's keepalive OPTIONS after a takeover go out only with the call's
/// messages: any fewer, never one more; after a reclaim one fewer or one
/// more; an unmoved call exactly as many. Each is sent at most twice, and its CSeq
/// is not counted in the BYE after it.
#[test]
fn keepalives_shift_with_the_serving_node() {
    let options = |cseqs: &[u32]| {
        let mut bob = vec![req("INVITE", 1, "x", ""), req("ACK", 1, "x", "b")];
        let last = cseqs.iter().max().copied().unwrap_or(1);
        bob.extend(cseqs.iter().map(|&c| req("OPTIONS", c, "x", "b")));
        bob.push(req("BYE", last + 1, "x", "b"));
        with_bob(bob)
    };
    let uncut = options(&[2, 3]);
    assert!(differences(&uncut, &options(&[2]), KILLED, false).is_empty(), "one fewer");
    assert!(differences(&uncut, &options(&[]), KILLED, false).is_empty(), "none after a takeover");
    assert_eq!(differences(&uncut, &options(&[2, 3, 4]), KILLED, false).len(), 1, "one more");
    assert!(
        differences(&uncut, &options(&[2, 3, 4]), REBOOTED, false).is_empty(),
        "a reclaim's earlier"
    );
    assert_eq!(
        differences(&uncut, &options(&[]), REBOOTED, false).len(),
        1,
        "two fewer, reclaimed"
    );
    assert_eq!(differences(&uncut, &options(&[]), SPLIT, false).len(), 1, "two fewer, unmoved");
    for unmoved in [Incident::BackupKilled, Incident::ReplicationCut, Incident::ProxiesDisagree] {
        let one_fewer = differences(&uncut, &options(&[2]), unmoved, false);
        assert_eq!(one_fewer.len(), 1, "one fewer, {unmoved:?}");
    }
    assert!(differences(&uncut, &options(&[2, 3, 3]), KILLED, false).is_empty(), "one sent again");
    assert_eq!(
        differences(&uncut, &options(&[2, 3, 3, 3]), KILLED, false).len(),
        1,
        "three copies"
    );
}

/// A request crossing a BYE may draw 481 in place of the uncut final, once
/// per call, when the call changed serving node and the party was sent that
/// BYE, lost with the primary or not, and 2xx where it was carried out only
/// when the BYE was lost; never a BYE's own final, never without the BYE,
/// never with no change of serving node, never for a second request of the
/// call, never answered more than 64·T1 from the BYE.
#[test]
fn a_request_crossing_the_bye_may_draw_481() {
    let crossing = |info_final: u16, bye_to_alice: bool| {
        let mut alice = vec![resp(200, 7, "INVITE"), resp(info_final, 8, "INFO")];
        if bye_to_alice {
            alice.push(req("BYE", 1, "b", "a"));
        }
        observed(alice, callee("x", 1), &[("i1", bye_ended())])
    };
    let uncut = crossing(200, true);
    assert!(differences(&uncut, &crossing(481, true), KILLED, true).is_empty());
    assert!(differences(&uncut, &crossing(481, true), REBOOTED, true).is_empty());
    assert!(differences(&uncut, &crossing(481, true), KILLED, false).is_empty(), "end known");
    assert_eq!(differences(&uncut, &crossing(481, true), Incident::BackupKilled, true).len(), 1);
    assert_eq!(differences(&uncut, &crossing(481, true), Incident::ProxiesDisagree, true).len(), 1);
    assert_eq!(differences(&crossing(200, false), &crossing(481, false), KILLED, true).len(), 1);
    assert_eq!(differences(&crossing(487, true), &crossing(403, true), KILLED, true).len(), 1);
    let refused = crossing(481, true);
    assert!(differences(&refused, &crossing(200, true), KILLED, true).is_empty(), "carried out");
    assert_eq!(
        differences(&refused, &crossing(200, true), KILLED, false).len(),
        1,
        "carried out, the end known"
    );
    let mut twice = crossing(481, true);
    twice.parties.get_mut("alice").unwrap().insert(2, resp(481, 8, "INFO"));
    assert_eq!(differences(&uncut, &twice, KILLED, true).len(), 1, "two 481 for one request");
    let mut two_requests = crossing(481, true);
    two_requests.parties.get_mut("alice").unwrap().insert(2, resp(481, 9, "INFO"));
    let mut uncut_two = uncut.clone();
    uncut_two.parties.get_mut("alice").unwrap().insert(2, resp(200, 9, "INFO"));
    let found = differences(&uncut_two, &two_requests, KILLED, true);
    assert_eq!(found.len(), 1, "two requests of one call refused: {found:?}");
    let mut long_before = crossing(481, true);
    long_before.parties.get_mut("alice").unwrap()[2].ms = 32_001;
    assert_eq!(differences(&uncut, &long_before, KILLED, true).len(), 1, "past 64·T1");
    let bye_481 = |status: u16| {
        let alice = vec![resp(200, 7, "INVITE"), resp(status, 8, "BYE"), req("BYE", 1, "b", "a")];
        observed(alice, callee("x", 1), &[("i1", bye_ended())])
    };
    assert_eq!(differences(&bye_481(200), &bye_481(481), KILLED, true).len(), 1, "a BYE's final");
}

/// Where the BYE's turn died unapplied with the primary, the survivor may
/// relay the request crossing the BYE to the BYE's sender, once, with the
/// hop ACK of an INVITE's 481; never where the survivor holds the end, with
/// no change of serving node, twice, nor to a party that sent no BYE.
#[test]
fn the_request_crossing_a_lost_bye_may_reach_the_bye_sender_once() {
    let bob = |relayed: &[Seen], bye_final: bool| {
        let mut bob = vec![req("INVITE", 1, "x", ""), req("ACK", 1, "x", "b")];
        bob.extend(relayed.iter().cloned());
        if bye_final {
            bob.push(resp(200, 2, "BYE"));
        }
        bob
    };
    let uncut = with_bob(bob(&[], true));
    let reinvite = [req("INVITE", 2, "x", "b"), req("ACK", 2, "x", "b")];
    let relayed = with_bob(bob(&reinvite, true));
    assert!(differences(&uncut, &relayed, KILLED, true).is_empty());
    assert!(differences(&uncut, &relayed, REBOOTED, true).is_empty());
    assert_eq!(differences(&uncut, &relayed, KILLED, false).len(), 1, "the survivor knew the end");
    assert_eq!(differences(&uncut, &relayed, Incident::BackupKilled, true).len(), 1, "unmoved");
    let no_bye =
        differences(&with_bob(bob(&[], false)), &with_bob(bob(&reinvite, false)), KILLED, true);
    assert_eq!(no_bye.len(), 1, "a party that sent no BYE");
    let twice = with_bob(bob(&[req("INFO", 2, "x", "b"), req("INFO", 3, "x", "b")], true));
    assert_eq!(differences(&uncut, &twice, KILLED, true).len(), 1, "two crossing requests");
    let stray_ack = with_bob(bob(&[req("INFO", 2, "x", "b"), req("ACK", 2, "x", "b")], true));
    assert_eq!(differences(&uncut, &stray_ack, KILLED, true).len(), 1, "an ACK of no INVITE");
}

fn final_ended() -> Disposition {
    ended(TerminationCause::RemoteFinal, LegDisposition::Bridged)
}

/// The caller alice, who hangs up: her call's answer, the requests the
/// B2BUA sends her, and her BYE's final.
fn hanging_up(sent: &[Seen], bye_final: u16) -> Vec<Seen> {
    let mut alice = vec![resp(100, 7, "INVITE"), resp(200, 7, "INVITE")];
    alice.extend(sent.iter().cloned());
    alice.push(resp(bye_final, 8, "BYE"));
    alice
}

/// The callee's INFO held past the caller's BYE, which died with the
/// primary: the survivor relays it, the caller refuses it 481, the survivor
/// ends her dialog with a BYE and her BYE's retransmission draws 481, the
/// CDR ending on that 481. Never where the survivor knew the end, with no
/// change of serving node, a 481 before the survivor's BYE, that BYE twice
/// or with no crossing request before it, nor a CDR ending on a final with
/// no BYE of the survivor's.
#[test]
fn a_bye_lost_with_the_primary_may_draw_481_once_the_survivor_ended_the_dialog() {
    let info = req("INFO", 2, "b", "a");
    let uncut = observed(
        hanging_up(std::slice::from_ref(&info), 200),
        callee("x", 1),
        &[("i1", bye_ended())],
    );
    let cut_with =
        |alice: Vec<Seen>, cdr: Disposition| observed(alice, callee("x", 1), &[("i1", cdr)]);
    let ended_by_survivor = hanging_up(&[info.clone(), req("BYE", 3, "b", "a")], 481);
    let cut = cut_with(ended_by_survivor.clone(), final_ended());
    assert!(differences(&uncut, &cut, UNANNOUNCED, true).is_empty());
    assert!(differences(&uncut, &cut, KILLED, true).is_empty());
    assert!(!differences(&uncut, &cut, UNANNOUNCED, false).is_empty(), "the survivor knew");
    assert!(!differences(&uncut, &cut, Incident::BackupKilled, true).is_empty(), "unmoved");
    let mut early = ended_by_survivor.clone();
    let refused = early.pop().expect("the BYE's final");
    early.insert(2, refused);
    let early_481 = cut_with(early, final_ended());
    assert!(!differences(&uncut, &early_481, KILLED, true).is_empty(), "481 before the BYE");
    let mut twice = ended_by_survivor;
    twice.insert(4, req("BYE", 4, "b", "a"));
    assert!(!differences(&uncut, &cut_with(twice, final_ended()), KILLED, true).is_empty());
    let uncrossed = observed(hanging_up(&[], 200), callee("x", 1), &[("i1", bye_ended())]);
    let ended_unprompted = cut_with(hanging_up(&[req("BYE", 2, "b", "a")], 481), final_ended());
    assert!(!differences(&uncrossed, &ended_unprompted, KILLED, true).is_empty(), "no crossing");
    let unended = cut_with(hanging_up(&[info], 200), final_ended());
    let found = differences(&uncut, &unended, KILLED, true);
    assert!(found.len() == 1 && found[0].starts_with("CDR: "), "{found:?}");
}

/// A REFER crossing the transferee's BYE, which died with the primary, is
/// carried out: the REFER answered 2xx, its NOTIFYs before the transferor's
/// BYE, the transfer target dialled and released, the transferee re-INVITEd
/// (she refuses it 481) and released, a second b-leg in the CDR. Never where
/// the survivor knew the end, with a target leg left up, a NOTIFY after the
/// BYE, a b-leg left up, or a second request carried out.
#[test]
fn a_refer_crossing_a_bye_lost_with_the_primary_may_be_carried_out() {
    let transferor = |sent: &[Seen], refer_final: u16| {
        let mut bob = vec![req("INVITE", 1, "x", ""), req("ACK", 1, "x", "b")];
        bob.extend(sent.iter().cloned());
        bob.push(req("BYE", 2 + sent.len() as u32, "x", "b"));
        bob.push(resp(refer_final, 5, "REFER"));
        bob
    };
    let uncut = observed(hanging_up(&[], 200), transferor(&[], 487), &[("i1", bye_ended())]);
    let transferee = hanging_up(
        &[req("INVITE", 2, "b", "a"), req("ACK", 2, "b", "a"), req("BYE", 3, "b", "a")],
        481,
    );
    let notifies = [req("NOTIFY", 2, "x", "b"), req("NOTIFY", 3, "x", "b")];
    let target = vec![req("INVITE", 1, "c", ""), req("ACK", 1, "c", "d"), req("BYE", 2, "c", "d")];
    let legs = |second: LegState| Disposition {
        ended: Some(TerminationCause::RemoteFinal),
        a_leg: LegState::Terminated,
        b_legs: vec![
            (LegState::Terminated, LegDisposition::Bridged),
            (second, LegDisposition::Bridged),
        ],
    };
    let carried = |bob: Vec<Seen>, charlie: Vec<Seen>, cdr: Disposition| {
        let mut o = observed(transferee.clone(), bob, &[("i1", cdr)]);
        o.parties.insert("charlie".into(), charlie);
        o
    };
    let cut = carried(transferor(&notifies, 202), target.clone(), legs(LegState::Terminated));
    assert!(differences(&uncut, &cut, KILLED, true).is_empty());
    assert!(!differences(&uncut, &cut, KILLED, false).is_empty(), "the survivor knew");
    let left_up =
        carried(transferor(&notifies, 202), target[..2].to_vec(), legs(LegState::Terminated));
    assert_eq!(differences(&uncut, &left_up, KILLED, true).len(), 1, "a target leg left up");
    let mut late = transferor(&notifies[..1], 202);
    late.insert(4, req("NOTIFY", 4, "x", "b"));
    let late_notify = carried(late, target.clone(), legs(LegState::Terminated));
    let found = differences(&uncut, &late_notify, KILLED, true);
    assert!(found[0].starts_with("bob: requests 4 differ"), "a NOTIFY after the BYE: {found:?}");
    let up = carried(transferor(&notifies, 202), target.clone(), legs(LegState::Confirmed));
    let found = differences(&uncut, &up, KILLED, true);
    assert!(found.len() == 1 && found[0].starts_with("CDR: "), "a b-leg left up: {found:?}");
    let mut two = transferor(&notifies, 202);
    two.push(resp(202, 6, "REFER"));
    let mut uncut_two = uncut.clone();
    uncut_two.parties.get_mut("bob").expect("bob").push(resp(487, 6, "REFER"));
    let twice = carried(two, target, legs(LegState::Terminated));
    assert_eq!(differences(&uncut_two, &twice, KILLED, true).len(), 1, "two carried out");
}

/// The caller's CANCEL crossing the callee's answer on an unannounced kill,
/// seen from either side: the callee answered and released, the caller
/// answered and hanging up at once or keeping its 487, one CDR saying so.
/// Not on another incident, and not with a CDR that disagrees.
#[test]
fn a_cancel_crossing_the_answer_on_an_unannounced_kill() {
    let cancelled = observed(
        vec![
            resp(100, 7, "INVITE"),
            resp(180, 7, "INVITE"),
            resp(200, 7, "CANCEL"),
            resp(487, 7, "INVITE"),
        ],
        vec![req("INVITE", 1, "x", ""), req("CANCEL", 1, "x", ""), req("ACK", 1, "x", "b")],
        &[("i1", ended(TerminationCause::RemoteCancel, LegDisposition::Rejected))],
    );
    let answered = observed(
        vec![resp(100, 7, "INVITE"), resp(200, 7, "INVITE"), resp(200, 8, "BYE")],
        vec![
            req("INVITE", 1, "x", ""),
            req("INVITE", 1, "x", ""),
            req("ACK", 1, "x", "b"),
            req("BYE", 2, "x", "b"),
        ],
        &[("i1", bye_ended())],
    );
    assert!(differences(&cancelled, &answered, UNANNOUNCED, false).is_empty());
    assert!(!differences(&cancelled, &answered, KILLED, false).is_empty(), "an announced kill");
    let mut cdr_unchanged = answered.clone();
    cdr_unchanged.cdrs = cancelled.cdrs.clone();
    assert!(!differences(&cancelled, &cdr_unchanged, UNANNOUNCED, false).is_empty(), "the CDR");
    let mut caller_keeps_487 = answered;
    caller_keeps_487.parties.insert("alice".into(), cancelled.parties["alice"].clone());
    assert!(
        !differences(&cancelled, &caller_keeps_487, UNANNOUNCED, false).is_empty(),
        "the CDR's end"
    );
    caller_keeps_487.cdrs.clear();
    let callee_answered = ended(TerminationCause::RemoteCancel, LegDisposition::Bridged);
    caller_keeps_487.cdrs.insert("i1".into(), vec![callee_answered]);
    assert!(
        differences(&cancelled, &caller_keeps_487, UNANNOUNCED, false).is_empty(),
        "the 487 kept"
    );
    assert!(
        !differences(&cancelled, &caller_keeps_487, KILLED, false).is_empty(),
        "announced, 487 kept"
    );
}

#[test]
fn cdrs_dedupe_on_incarnation_then_compare_their_disposition() {
    let cdrs = |records: &[(&str, Disposition)]| observed(caller(), callee("x", 1), records);
    assert!(differs(&cdrs(&[("i9", bye_ended()), ("i9", bye_ended())]), KILLED).is_empty());
    assert!(differs(&cdrs(&[]), KILLED).is_empty(), "the dead worker's unpublished CDR");
    let timeout = ended(TerminationCause::RemoteCancel, LegDisposition::Bridged);
    assert!(differs(&cdrs(&[("i1", timeout.clone())]), KILLED)[0].starts_with("CDR: "));
    let disagree = differs(&cdrs(&[("i1", bye_ended()), ("i1", timeout)]), KILLED);
    assert!(disagree[0].contains("disagree"));
    let reborn = cdrs(&[("i1", bye_ended()), ("i2", bye_ended())]);
    assert_eq!(differs(&reborn, KILLED).len(), 1, "a second incarnation is a second call");
}

/// A cell whose service deadline fired is held to the uncut run before its
/// instant only: what each party was delivered by then starts its uncut
/// transcript; the deadline's release, and the CDR, are its own.
#[test]
fn a_fired_deadline_holds_what_came_before_it() {
    let at = |mut s: Seen, ms: u64| {
        s.ms = ms;
        s
    };
    let released = |ringing: u16| {
        let alice = vec![
            at(resp(100, 7, "INVITE"), 10),
            at(resp(ringing, 7, "INVITE"), 20),
            at(resp(480, 7, "INVITE"), 6_000),
        ];
        let bob = vec![at(req("INVITE", 1, "x", ""), 15), at(req("CANCEL", 1, "x", ""), 6_000)];
        let released = ended(TerminationCause::RemoteCancel, LegDisposition::Rejected);
        observed(alice, bob, &[("i1", released)])
    };
    let before = 5_980;
    let held = differences_before(&uncut(), &released(180), UNANNOUNCED, false, before);
    assert!(held.is_empty(), "{held:?}");
    let departed = differences_before(&uncut(), &released(183), UNANNOUNCED, false, before);
    assert_eq!(departed.len(), 1, "a 183 before the deadline: {departed:?}");
    assert!(departed[0].starts_with("alice: before the service deadline fired"));
}
