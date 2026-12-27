//! Each breach on a call written by hand: a system at port 5080 between the
//! caller, at 5060, and two destinations, at 5070 and 5090.

use super::*;

const SUT: u16 = 5080;

/// One datagram: when, the leg, whether the system sent it, its start line,
/// CSeq method and branch, and the media address it describes.
type Line = (u64, &'static str, bool, &'static str, &'static str, &'static str, Option<u8>);

fn datagram(&(t_ms, leg, by_sut, start, method, branch, media): &Line) -> Datagram {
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
    let tag = media.filter(|_| start.starts_with("SIP/2.0")).map(|host| format!(";tag=t{host}"));
    let tag = tag.unwrap_or_default();
    let raw = format!(
        "{start}\r\nVia: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK-{branch}\r\n\
         To: <sip:15550100@example.com>{tag}\r\nCall-ID: c-{leg}\r\nCSeq: 1 {method}\r\nContent-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n{body}",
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
    let sent: Vec<Datagram> = call.iter().map(datagram).collect();
    breaches(&sent).into_iter().map(|f| f.clause).collect()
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
        breaches(&sent).into_iter().map(|f| f.clause).collect::<Vec<_>>()
    };
    assert_eq!(on_one_dialog(Some(1)), ["answered_twice"]);
    assert!(on_one_dialog(None).is_empty());
}
