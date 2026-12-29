//! Each breach on a call written by hand: a system at port 5080 between the
//! caller, at 5060, and two destinations, at 5070 and 5090.

use super::*;

const SUT: u16 = 5080;

/// One datagram: when, the leg, whether the system sent it, its start line,
/// CSeq method and branch, and the media address it describes.
type Line = (u64, &'static str, bool, &'static str, &'static str, &'static str, Option<u8>);

fn datagram(&(t_ms, leg, by_sut, start, method, branch, media): &Line) -> Datagram {
    let tag = media.filter(|_| start.starts_with("SIP/2.0")).map(|host| format!("t{host}"));
    let cseq = format!("1 {method}");
    let tags = ("a", tag.as_deref().unwrap_or_default());
    sent((t_ms, leg, by_sut), start, (&cseq, branch), tags, media)
}

/// The datagram of the hop `(t_ms, leg, by_sut)`: its start line, with the
/// rows it adds, its CSeq and branch, its From and To tags and the media
/// address it describes.
fn sent(
    (t_ms, leg, by_sut): (u64, &str, bool),
    start: &str,
    (cseq, branch): (&str, &str),
    (from, to): (&str, &str),
    media: Option<u8>,
) -> Datagram {
    let at = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
    let party = at(match leg {
        FIRST => 5070,
        SECOND => 5090,
        _ => 5060,
    });
    let (src, dst) = if by_sut { (at(SUT), party) } else { (party, at(SUT)) };
    let body = media.map_or(String::new(), |host| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.{host}\r\ns=-\r\nc=IN IP4 192.0.2.{host}\r\n\
             t=0 0\r\nm=audio 20000 RTP/AVP 0\r\n"
        )
    });
    let tag = if to.is_empty() { String::new() } else { format!(";tag={to}") };
    let raw = format!(
        "{start}\r\nVia: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK-{branch}\r\n\
         From: <sip:15550199@example.com>;tag={from}\r\n\
         To: <sip:15550100@example.com>{tag}\r\nCall-ID: c-{leg}\r\nCSeq: {cseq}\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    Datagram { t_ms, leg: leg.into(), src, dst, fault: None, raw: raw.into_bytes() }
}

const INVITE: &str = "INVITE sip:15550100@example.com SIP/2.0";
const RINGING: &str = "SIP/2.0 180 Ringing";
const OK: &str = "SIP/2.0 200 OK";
const ACK: &str = "ACK sip:15550100@example.com SIP/2.0";
const BYE: &str = "BYE sip:15550100@example.com SIP/2.0";
const CANCEL: &str = "CANCEL sip:15550100@example.com SIP/2.0";
const UPDATE: &str = "UPDATE sip:15550100@example.com SIP/2.0";
/// A provisional that answers her offer (RFC 3262 §5).
const RELIABLE: &str = "SIP/2.0 183 Session Progress\r\nRequire: 100rel\r\nRSeq: 1";
const REFUSED: &str = "SIP/2.0 503 Service Unavailable";
const CANCELLED: &str = "SIP/2.0 487 Request Terminated";

/// A call whose first destination rang, took the system's CANCEL and answered
/// across it, whose second one answered, and which the caller ended.
const CALL: [Line; 12] = [
    (0, "alice", false, INVITE, "INVITE", "a", Some(1)),
    (1, FIRST, true, INVITE, "INVITE", "b1", Some(1)),
    (2, FIRST, false, RINGING, "INVITE", "b1", Some(11)),
    (3, "alice", true, RINGING, "INVITE", "a", Some(11)),
    (10, FIRST, true, CANCEL, "CANCEL", "b1", None),
    (10, SECOND, true, INVITE, "INVITE", "b2", Some(1)),
    (11, FIRST, false, OK, "INVITE", "b1", Some(11)),
    (12, FIRST, true, ACK, "ACK", "b3", None),
    (12, FIRST, true, BYE, "BYE", "b4", None),
    (20, SECOND, false, OK, "INVITE", "b2", Some(12)),
    (21, "alice", true, OK, "INVITE", "a", Some(12)),
    (30, "alice", false, BYE, "BYE", "a2", None),
];

/// The clauses [`CALL`] breaks once `change` was made to it.
fn broken(change: impl Fn(&mut Vec<Line>)) -> Vec<String> {
    let mut call = CALL.to_vec();
    change(&mut call);
    clauses(&call.iter().map(datagram).collect::<Vec<_>>())
}

/// The clauses the call `sent` breaks.
fn clauses(sent: &[Datagram]) -> Vec<String> {
    breaches(sent).into_iter().map(|f| f.clause).collect()
}

#[test]
fn a_call_moved_as_owed_breaks_nothing() {
    assert!(broken(|_| {}).is_empty());
}

#[test]
fn a_second_invite_on_the_first_one_s_branch_is_a_breach() {
    assert_eq!(broken(|call| call[5].5 = "b1"), ["branch_reused"]);
}

/// The first destination may hang up first: its BYE ends the dialog where the
/// system took it, not where it knew no such dialog.
#[test]
fn a_first_destination_s_own_bye_counts_where_it_was_taken() {
    let hangs_up = |answer: &'static str| {
        broken(move |call| {
            call[8] = (12, FIRST, false, BYE, "BYE", "b4", None);
            call.insert(9, (13, FIRST, true, answer, "BYE", "b4", None));
        })
    };
    assert!(hangs_up(OK).is_empty());
    assert_eq!(hangs_up("SIP/2.0 481 Call/Transaction Does Not Exist"), ["answer_unreleased"]);
}

/// A late 2xx of the first destination owes an ACK and a BYE.
#[test]
fn a_first_destination_left_up_is_a_breach() {
    assert_eq!(broken(|call| _ = call.remove(8)), ["answer_unreleased"]);
    assert_eq!(broken(|call| _ = call.remove(7)), ["answer_unreleased"]);
    let ringing = broken(|call| call.retain(|l| l.1 != FIRST || l.0 < 10));
    assert_eq!(ringing, ["not_cancelled"]);
}

/// The first destination's address in the caller's 200 is a breach, unless
/// that destination's own answer connects her: the system hung up on no
/// destination then.
#[test]
fn a_first_destination_s_address_told_after_the_switch_is_a_breach() {
    let stale = |call: &mut Vec<Line>| call[10].6 = Some(11);
    assert_eq!(broken(stale), ["stale_media"]);
    let mut call = CALL.to_vec();
    stale(&mut call);
    let call = from_another_port(call.iter().map(datagram).collect());
    assert_eq!(clauses(&call), ["stale_media"]);
    let taken = |call: &mut Vec<Line>| {
        stale(call);
        call[8].2 = false;
        call[8].0 = 40;
        call.push((41, FIRST, true, OK, "BYE", "b4", None));
    };
    assert!(broken(taken).is_empty());
}

/// Her offer answered from both destinations on one dialog is a breach, on a
/// dialog each it is none; nor is it where her INVITE offered nothing.
#[test]
fn a_second_answer_on_the_first_destination_s_dialog_is_a_breach() {
    let on_one_dialog = |offered: Option<u8>| {
        let mut call = CALL.to_vec();
        call[0].6 = offered;
        let mut sent: Vec<Datagram> = call.iter().map(datagram).collect();
        let ok = String::from_utf8(sent[10].raw.clone()).unwrap();
        sent[10].raw = ok.replace("tag=t12", "tag=t11").into_bytes();
        sent
    };
    assert_eq!(clauses(&on_one_dialog(Some(1))), ["answered_twice"]);
    assert_eq!(clauses(&from_another_port(on_one_dialog(Some(1)))), ["answered_twice"]);
    assert!(clauses(&on_one_dialog(None)).is_empty());
}

/// The call `sent`, the system calling out from another port than the one the
/// caller reaches it at.
fn from_another_port(mut sent: Vec<Datagram>) -> Vec<Datagram> {
    for d in sent.iter_mut().filter(|d| d.leg == FIRST || d.leg == SECOND) {
        let ours = if d.src.port() == SUT { &mut d.src } else { &mut d.dst };
        ours.set_port(SUT + 1);
    }
    sent
}

/// A call whose first destination answers the caller's offer reliably, on her
/// dialog `t1`, then refuses, and whose second one answers; `told` is what she
/// and the system say to each other from then on.
fn moved_after_a_reliable_answer(told: impl IntoIterator<Item = Datagram>) -> Vec<Datagram> {
    let hers = "alice";
    let mut call = vec![
        sent((0, hers, false), INVITE, ("1 INVITE", "a"), ("a", ""), Some(1)),
        sent((1, FIRST, true), INVITE, ("1 INVITE", "b1"), ("a", ""), Some(1)),
        sent((2, FIRST, false), RELIABLE, ("1 INVITE", "b1"), ("a", "t1"), Some(11)),
        sent((3, hers, true), RELIABLE, ("1 INVITE", "a"), ("a", "t1"), Some(11)),
        sent((600, FIRST, false), REFUSED, ("1 INVITE", "b1"), ("a", "t1"), None),
        sent((601, FIRST, true), ACK, ("1 ACK", "b1"), ("a", "t1"), None),
        sent((602, SECOND, true), INVITE, ("1 INVITE", "b2"), ("a", ""), Some(1)),
        sent((700, SECOND, false), OK, ("1 INVITE", "b2"), ("a", "t2"), Some(12)),
    ];
    call.extend(told);
    call.push(sent((1900, hers, false), BYE, ("9 BYE", "bye"), ("a", "t1"), None));
    call
}

/// The caller's 2xx on `t1`, naming `media`, and her ACK.
fn answered_on_t1(media: Option<u8>) -> [Datagram; 2] {
    [
        sent((710, "alice", true), OK, ("1 INVITE", "a"), ("a", "t1"), media),
        sent((711, "alice", false), ACK, ("1 ACK", "k"), ("a", "t1"), None),
    ]
}

/// The system's UPDATE on `t1` naming where the second destination takes its
/// media, and her answer.
fn moved_by_update(t_ms: u64) -> [Datagram; 2] {
    let (cseq, tags) = (("1 UPDATE", "u"), ("t1", "a"));
    [
        sent((t_ms, "alice", true), UPDATE, cseq, tags, Some(12)),
        sent((t_ms + 1, "alice", false), OK, cseq, tags, Some(1)),
    ]
}

/// A system may move the session its first destination answered reliably by an
/// UPDATE of its own (RFC 3311 §5.1), then repeat that description in her 2xx,
/// or state none there.
#[test]
fn a_session_moved_by_an_update_breaks_nothing() {
    for repeated in [Some(12), None] {
        let told = moved_by_update(701).into_iter().chain(answered_on_t1(repeated));
        assert!(clauses(&moved_after_a_reliable_answer(told)).is_empty(), "{repeated:?}");
    }
}

/// A caller confirmed on the first destination's dialog and told nothing of
/// the second one's media is a breach. A later UPDATE moves her in time, one
/// lost on its way included; a call she never confirmed owes her nothing.
#[test]
fn a_caller_left_on_the_first_destination_s_media_is_a_breach() {
    let left = || answered_on_t1(None).to_vec();
    assert_eq!(clauses(&moved_after_a_reliable_answer(left())), ["left_on_first"]);
    let mut later = left();
    later.extend(moved_by_update(900));
    assert!(clauses(&moved_after_a_reliable_answer(later.clone())).is_empty());
    later.truncate(3);
    later[2].fault = Some(Fault::Dropped);
    assert!(clauses(&moved_after_a_reliable_answer(later)).is_empty());
    let unconfirmed = left().into_iter().take(1);
    assert!(clauses(&moved_after_a_reliable_answer(unconfirmed)).is_empty());
}

/// The first destination's own 2xx, which the system took and kept, answers
/// her: she is on its media by right.
#[test]
fn a_caller_the_first_destination_answered_is_left_on_nothing() {
    let on_first = |call: &mut Vec<Line>| {
        call[8] = (40, FIRST, true, BYE, "BYE", "b4", None);
        call[10].6 = Some(11);
        call.insert(11, (22, "alice", false, ACK, "ACK", "a3", None));
    };
    assert!(broken(on_first).is_empty());
}

/// Her UPDATE on the first destination's early dialog, answered by it while it
/// still rings, its CANCEL lost: the answer relayed names its media by right.
/// A description the system sends her of its own accord does not.
#[test]
fn a_ringing_first_destination_s_answer_to_an_update_is_relayed() {
    let call = |update: [Datagram; 2]| {
        let hers = "alice";
        let mut call = vec![
            sent((0, hers, false), INVITE, ("1 INVITE", "a"), ("a", ""), Some(1)),
            sent((1, FIRST, true), INVITE, ("1 INVITE", "b1"), ("a", ""), Some(1)),
            sent((2, FIRST, false), RELIABLE, ("1 INVITE", "b1"), ("a", "t1"), Some(11)),
            sent((3, hers, true), RELIABLE, ("1 INVITE", "a"), ("a", "t1"), Some(11)),
            sent((20_000, FIRST, true), CANCEL, ("1 CANCEL", "b1"), ("a", ""), None),
            sent((20_000, SECOND, true), INVITE, ("1 INVITE", "b2"), ("a", ""), Some(1)),
        ];
        call.extend(update);
        call.extend([
            sent((20_500, FIRST, true), CANCEL, ("1 CANCEL", "b1"), ("a", ""), None),
            sent((20_501, FIRST, false), CANCELLED, ("1 INVITE", "b1"), ("a", "t1"), None),
            sent((20_600, SECOND, false), OK, ("1 INVITE", "b2"), ("a", "t2"), Some(12)),
            sent((20_601, hers, true), OK, ("1 INVITE", "a"), ("a", "t2"), Some(12)),
            sent((20_602, hers, false), ACK, ("1 ACK", "k"), ("a", "t2"), None),
        ]);
        call[4].fault = Some(Fault::Dropped);
        clauses(&call)
    };
    let (cseq, tags) = (("3 UPDATE", "u"), ("a", "t1"));
    let asked = [
        sent((20_050, "alice", false), UPDATE, cseq, tags, Some(1)),
        sent((20_053, "alice", true), OK, cseq, tags, Some(11)),
    ];
    assert!(call(asked).is_empty());
    let pushed = [
        sent((20_050, "alice", true), UPDATE, ("1 UPDATE", "u"), ("t1", "a"), Some(11)),
        sent((20_053, "alice", false), OK, ("1 UPDATE", "u"), ("t1", "a"), Some(1)),
    ];
    assert_eq!(call(pushed), ["stale_media"]);
}

/// A second destination INVITEd after the 200 to the caller's CANCEL is a
/// breach; one INVITEd before it is none, its INVITE sent again after
/// included.
#[test]
fn a_destination_tried_after_the_caller_s_cancel_is_a_breach() {
    let cancelled = |second: [u64; 2]| {
        broken(|call| {
            *call = vec![
                (0, "alice", false, INVITE, "INVITE", "a", Some(1)),
                (1, FIRST, true, INVITE, "INVITE", "b1", Some(1)),
                (2, FIRST, false, RINGING, "INVITE", "b1", None),
                (3, "alice", true, RINGING, "INVITE", "a", None),
                (300, "alice", false, CANCEL, "CANCEL", "a", None),
                (301, "alice", true, OK, "CANCEL", "a", None),
                (301, "alice", true, CANCELLED, "INVITE", "a", None),
                (302, FIRST, true, CANCEL, "CANCEL", "b1", None),
                (303, FIRST, false, CANCELLED, "INVITE", "b1", None),
            ];
            call.extend(second.map(|t| (t, SECOND, true, INVITE, "INVITE", "b2", Some(1))));
        })
    };
    assert_eq!(cancelled([304, 804]), ["tried_after_cancel"]);
    assert!(cancelled([299, 799]).is_empty());
}
