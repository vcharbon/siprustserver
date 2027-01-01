use crate::out::{ladder, Datagram, Message};

const ALICE: &str = "192.0.2.1:5060";
const BOB: &str = "192.0.2.9:5060";
const CHARLIE: &str = "192.0.2.11:5060";
const CALLER_SIDE: &str = "192.0.2.5:5060";
const CALLED_SIDE: &str = "192.0.2.6:5060";

const INVITE: &str = "INVITE";
const RE_INVITE: &str = "re-INVITE";
const RINGING: &str = "180 Ringing";

/// One datagram: its leg, its source, its destination and what it is, a
/// response by its status and reason.
type Sent<'a> = (&'a str, &'a str, &'a str, &'a str);

fn raw(what: &str) -> String {
    let (start, to_tag, method) = match what {
        RE_INVITE => ("INVITE sip:bob@192.0.2.9 SIP/2.0".to_string(), ";tag=b", INVITE),
        status if status.starts_with(char::is_numeric) => {
            (format!("SIP/2.0 {status}"), ";tag=b", INVITE)
        }
        INVITE => (format!("{INVITE} sip:bob@192.0.2.9 SIP/2.0"), "", INVITE),
        method => (format!("{method} sip:bob@192.0.2.9 SIP/2.0"), ";tag=b", method),
    };
    format!(
        "{start}\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1\r\nTo: <sip:bob@192.0.2.9>{to_tag}\r\n\
         Call-ID: c1\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n"
    )
}

/// Each line of the ladder of `call`, its datagrams one millisecond apart at
/// a system stated at [`CALLER_SIDE`], as `<sender> -> <receiver>`.
fn ends(call: &[Sent]) -> Vec<String> {
    let messages: Vec<Message> = (0..)
        .zip(call)
        .map(|(t_ms, (leg, src, dst, what))| {
            let d = Datagram {
                t_ms,
                leg: leg.to_string(),
                src: src.parse().unwrap(),
                dst: dst.parse().unwrap(),
                fault: None,
                raw: raw(what).into_bytes(),
            };
            Message::of(Some("0x1"), "c1", &d)
        })
        .collect();
    let messages: Vec<&Message> = messages.iter().collect();
    ladder(&messages, Some(CALLER_SIDE))
        .iter()
        .map(|line| line.split_whitespace().skip(1).take(3).collect::<Vec<_>>().join(" "))
        .collect()
}

/// A called leg the system opens from an address of its own reads `sut` at
/// that address both ways, whichever port the party answers or asks from.
#[test]
fn the_address_the_system_calls_from_reads_as_the_system() {
    let bob_elsewhere = "192.0.2.9:5090";
    let call = [
        ("caller", ALICE, CALLER_SIDE, INVITE),
        ("bob", CALLED_SIDE, BOB, INVITE),
        ("bob", BOB, CALLED_SIDE, RINGING),
        ("caller", CALLER_SIDE, ALICE, RINGING),
        ("bob", bob_elsewhere, CALLED_SIDE, RE_INVITE),
        ("bob", CALLED_SIDE, bob_elsewhere, "BYE"),
    ];
    assert_eq!(
        ends(&call),
        ["caller -> sut", "sut -> bob", "bob -> sut", "sut -> caller", "bob -> sut", "sut -> bob",]
    );
}

/// Forks and a transfer's target each read as their own leg, the system at
/// every address it opens one from.
#[test]
fn every_leg_the_system_opens_reads_it_at_its_address() {
    let third = "192.0.2.7:5060";
    let call = [
        ("caller", ALICE, CALLER_SIDE, INVITE),
        ("bob1", CALLED_SIDE, BOB, INVITE),
        ("bob2", CALLED_SIDE, BOB, INVITE),
        ("bob1", BOB, CALLED_SIDE, "REFER"),
        ("charlie", third, CHARLIE, INVITE),
        ("charlie", CHARLIE, third, RINGING),
    ];
    assert_eq!(
        ends(&call),
        [
            "caller -> sut",
            "sut -> bob1",
            "sut -> bob2",
            "bob1 -> sut",
            "sut -> charlie",
            "charlie -> sut",
        ]
    );
}

/// A caller and a called party on one address are still two legs of the
/// system, a retransmission of the caller's INVITE included.
#[test]
fn parties_on_one_address_face_the_system_at_both_of_its_own() {
    let call = [
        ("caller", ALICE, CALLER_SIDE, INVITE),
        ("bob", CALLED_SIDE, ALICE, INVITE),
        ("caller", ALICE, CALLER_SIDE, INVITE),
        ("bob", ALICE, CALLED_SIDE, RINGING),
    ];
    assert_eq!(ends(&call), ["caller -> sut", "sut -> bob", "caller -> sut", "bob -> sut"]);
}

/// Hops in front of the system and behind it are none of its addresses,
/// however many a request crosses, nor is the caller in front of them.
#[test]
fn a_chain_of_hops_is_not_the_system() {
    let (p1, p2, p3) = ("192.0.2.21:5060", "192.0.2.22:5060", "192.0.2.23:5060");
    let behind = "192.0.2.24:5060";
    let call = [
        ("alice", ALICE, p1, INVITE),
        ("p2", p1, p2, INVITE),
        ("p3", p2, p3, INVITE),
        ("p3", p3, CALLER_SIDE, INVITE),
        ("behind", CALLER_SIDE, behind, INVITE),
        ("bob", behind, BOB, INVITE),
    ];
    assert_eq!(
        ends(&call),
        ["alice -> alice", "p2 -> p2", "p3 -> p3", "p3 -> sut", "sut -> behind", "behind -> bob"]
    );
}

/// A call whose INVITE never reaches the stated address shows no address of
/// the system: its caller opens a leg as the system would.
#[test]
fn a_call_that_never_reaches_the_system_names_none() {
    let call = [("alice", ALICE, "192.0.2.21:5060", INVITE)];
    assert_eq!(ends(&call), ["alice -> alice"]);
}

/// A leg whose first INVITE the log lacks does not tell the system's end,
/// and a party's re-INVITE there does not pass for it.
#[test]
fn a_leg_whose_opening_is_not_logged_names_none() {
    let call = [
        ("caller", ALICE, CALLER_SIDE, INVITE),
        ("bob", BOB, CALLED_SIDE, RINGING),
        ("bob", BOB, CALLED_SIDE, RE_INVITE),
    ];
    assert_eq!(ends(&call), ["caller -> sut", "bob -> bob", "bob -> bob"]);
}
