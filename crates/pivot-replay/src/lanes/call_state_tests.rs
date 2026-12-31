//! A cell's state over messages no plain call shows: a late copy, a re-INVITE,
//! a second call, a dial challenged, a fork let go.

use super::*;

/// The states told of two calls, off the legs `A` and `C`, by the datagrams `said`.
fn told(said: &[(&str, Dir, &str)]) -> Vec<CallState> {
    let states = Arc::new(Mutex::new(Vec::new()));
    let callers = ["A", "C"].map(|leg| (leg.to_string(), Caller::default()));
    let tap = CallStates {
        calls: Mutex::new(Calls { callers: callers.into(), told: None }),
        tell: {
            let states = states.clone();
            Arc::new(move |state| states.lock().unwrap().push(state))
        },
    };
    for (leg, dir, wire) in said {
        tap.datagram(leg, *dir, wire.replace('|', "\r\n").as_bytes());
    }
    let states = states.lock().unwrap().clone();
    states
}

const DIAL: &str = "INVITE sip:bob@example.com SIP/2.0|To: <sip:bob@example.com>|CSeq: 1 INVITE||";
const TRYING: &str = "SIP/2.0 100 Trying|To: <sip:bob@example.com>|CSeq: 1 INVITE||";
const RINGING: &str = "SIP/2.0 180 Ringing|To: <sip:bob@example.com>;tag=b|CSeq: 1 INVITE||";
const ANSWER: &str = "SIP/2.0 200 OK|To: <sip:bob@example.com>;tag=b|CSeq: 1 INVITE||";
const BYE: &str = "BYE sip:alice@example.com SIP/2.0|From: <sip:bob@example.com>;tag=b|\
    To: <sip:alice@example.com>;tag=a|CSeq: 7 BYE||";

#[test]
fn each_change_is_told_once_whatever_is_repeated_or_offered_again() {
    use CallState::{Over, Ringing, Up};
    let again = DIAL.replace("com>|", "com>;tag=b|").replace("1 INVITE", "2 INVITE");
    let refused =
        "SIP/2.0 488 Not Acceptable Here|To: <sip:bob@example.com>;tag=b|CSeq: 2 INVITE||";
    let call = [
        ("A", Dir::Out, DIAL),
        ("A", Dir::In, TRYING),
        ("A", Dir::In, RINGING),
        ("A", Dir::In, RINGING),
        ("A", Dir::In, ANSWER),
        ("A", Dir::Out, &again),
        ("A", Dir::In, refused),
        ("B", Dir::In, BYE),
        ("A", Dir::In, BYE),
        ("A", Dir::In, ANSWER),
    ];
    assert_eq!(told(&call), [Ringing, Up, Over]);
}

#[test]
fn a_cell_of_two_calls_is_up_while_one_of_them_is() {
    use CallState::{Over, Ringing, Up};
    let calls = [
        ("A", Dir::Out, DIAL),
        ("A", Dir::In, ANSWER),
        ("C", Dir::Out, DIAL),
        ("C", Dir::In, RINGING),
        ("A", Dir::In, BYE),
        ("C", Dir::In, ANSWER),
        ("C", Dir::In, BYE),
    ];
    assert_eq!(told(&calls), [Up, Ringing, Up, Over]);
}

#[test]
fn a_dial_sent_again_with_credentials_rings_as_the_first_would() {
    use CallState::{Over, Ringing};
    let challenge = "SIP/2.0 401 Unauthorized|To: <sip:bob@example.com>;tag=x|CSeq: 1 INVITE||";
    let calls = [
        ("A", Dir::Out, DIAL),
        ("A", Dir::In, challenge),
        ("A", Dir::Out, &DIAL.replace("1 INVITE", "2 INVITE")),
        ("A", Dir::In, challenge),
        ("A", Dir::In, &RINGING.replace("1 INVITE", "2 INVITE")),
    ];
    assert_eq!(told(&calls), [Over, Ringing]);
}

#[test]
fn a_call_stays_up_when_the_bye_is_of_another_dialog_than_the_one_answered_first() {
    use CallState::{Over, Up};
    let fork_let_go = "BYE sip:bob@example.com SIP/2.0|From: <sip:alice@example.com>;tag=a|\
        To: <sip:bob@example.com>;tag=c|CSeq: 2 BYE||";
    let calls = [
        ("A", Dir::Out, DIAL),
        ("A", Dir::In, ANSWER),
        ("A", Dir::In, &ANSWER.replace("tag=b", "tag=c")),
        ("A", Dir::Out, fork_let_go),
        ("A", Dir::In, &BYE.replace("tag=b", "tag=z")),
        ("A", Dir::Out, &fork_let_go.replace("tag=c", "tag=b")),
    ];
    assert_eq!(told(&calls[..4]), [Up], "the caller lets an extra fork go");
    assert_eq!(told(&calls[..5]), [Up], "a BYE of a dialog the caller does not have");
    assert_eq!(told(&calls), [Up, Over]);
}
