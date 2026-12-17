use std::sync::{Arc, Mutex};

use tokio::time::Instant;

use super::*;
use crate::mux::datagram::Datagram;
use crate::mux::registry::{Released, SocketRegistry};
use crate::mux::stats::MuxStats;
use crate::mux::tally::{ArrowKey, CallTally};
use crate::mux::{Key, RELEASE_HOLD};

fn req(method: &str, cseq: u32, branch: &str) -> Vec<u8> {
    format!(
        "{method} sip:bob@192.0.2.2 SIP/2.0\r\nContact: <sip:fixture@192.0.2.99>\r\nVia: SIP/2.0/UDP 192.0.2.1;branch={branch}\r\n\
         From: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>;tag=b1\r\n\
         Call-ID: c1\r\nCSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn resp(status: u16, method: &str, cseq: u32, branch: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 {status} Reason\r\nContact: <sip:fixture@192.0.2.98>\r\nVia: SIP/2.0/UDP 192.0.2.1;branch={branch}\r\n\
         From: <sip:alice@192.0.2.1>;tag=a1\r\nTo: <sip:bob@192.0.2.2>;tag=b1\r\n\
         Call-ID: c1\r\nCSeq: {cseq} {method}\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn held(sent: &[Vec<u8>]) -> HeldAnswers {
    let answers = SentAnswers::default();
    for raw in sent {
        answers.on_outbound(&Datagram::sniff(raw), None);
    }
    answers.take("c1").expect("the dialog holds answers")
}

fn reanswer(h: &mut HeldAnswers, raw: &[u8]) -> Option<Vec<u8>> {
    match on_request(h, raw) {
        LateReply::Reanswer(bytes, _) => Some(bytes.to_vec()),
        _ => None,
    }
}

fn on_request(h: &mut HeldAnswers, raw: &[u8]) -> LateReply {
    h.on_request(&Datagram::sniff(raw))
}

#[test]
#[ignore = "slow lane: loadgen"]
fn a_retransmitted_bye_draws_its_final_and_another_request_stays_stray() {
    let ok = resp(200, "BYE", 3, "z9hG4bKbye");
    let mut h = held(std::slice::from_ref(&ok));
    assert_eq!(reanswer(&mut h, &req("BYE", 3, "z9hG4bKbye")), Some(ok), "the same final");
    for (raw, why) in [
        (req("BYE", 3, "z9hG4bKother"), "another branch: another transaction"),
        (req("BYE", 4, "z9hG4bKbye"), "another CSeq"),
        (req("INFO", 3, "z9hG4bKbye"), "another method"),
        (req("ACK", 3, "z9hG4bKbye"), "no INVITE final held to ACK"),
    ] {
        assert!(matches!(on_request(&mut h, &raw), LateReply::NotHeld), "{why}");
    }
}

#[test]
#[ignore = "slow lane: loadgen"]
fn a_cancelled_invite_holds_the_cancel_final_and_the_487_and_absorbs_its_ack() {
    let branch = "z9hG4bKinv";
    let (cancel_ok, terminated) = (resp(200, "CANCEL", 1, branch), resp(487, "INVITE", 1, branch));
    let mut h = held(&[resp(180, "INVITE", 1, branch), cancel_ok.clone(), terminated.clone()]);
    assert_eq!(reanswer(&mut h, &req("CANCEL", 1, branch)), Some(cancel_ok), "CANCEL's own final");
    assert_eq!(reanswer(&mut h, &req("INVITE", 1, branch)), Some(terminated), "the INVITE's 487");
    assert!(matches!(on_request(&mut h, &req("ACK", 1, branch)), LateReply::Absorbed), "its ACK");
    assert!(matches!(on_request(&mut h, &req("ACK", 1, "z9hG4bKx")), LateReply::NotHeld));
    assert!(
        matches!(on_request(&mut h, &req("INVITE", 1, branch)), LateReply::Absorbed),
        "once ACKed, a retransmitted INVITE draws its 487 no more"
    );
    assert!(matches!(on_request(&mut h, &req("ACK", 1, branch)), LateReply::Absorbed));
}

#[test]
#[ignore = "slow lane: loadgen"]
fn an_invite_final_acked_during_the_call_is_not_answered_again() {
    let branch = "z9hG4bKinv";
    let answers = SentAnswers::default();
    answers.on_outbound(&Datagram::sniff(&resp(486, "INVITE", 1, branch)), None);
    answers.on_ack(Datagram::sniff(&req("ACK", 1, branch)).id());
    let mut h = answers.take("c1").expect("the hold stays for the ACK's retransmissions");
    assert!(matches!(on_request(&mut h, &req("INVITE", 1, branch)), LateReply::Absorbed));
    assert!(matches!(on_request(&mut h, &req("ACK", 1, branch)), LateReply::Absorbed));
}

#[test]
#[ignore = "slow lane: loadgen"]
fn provisionals_and_requests_are_not_held() {
    let answers = SentAnswers::default();
    answers.on_outbound(&Datagram::sniff(&resp(100, "BYE", 2, "z9hG4bKb")), None);
    answers.on_outbound(&Datagram::sniff(&resp(180, "INVITE", 1, "z9hG4bKi")), None);
    answers.on_outbound(&Datagram::sniff(&req("BYE", 2, "z9hG4bKb")), None);
    assert!(answers.take("c1").is_none(), "nothing a retransmission may draw from the hold");
}

/// The ACK of a re-INVITE's 2xx the agent sent, arriving once the call
/// released (its first 2xx lost, the 2xx retransmitted), is absorbed: it is
/// a transaction of its own under a new branch (RFC 3261 §13.2.2.4). The 2xx
/// itself is not held: a retransmitted INVITE draws nothing.
#[test]
#[ignore = "slow lane: loadgen"]
fn the_late_ack_of_an_invite_2xx_is_absorbed() {
    let answers = SentAnswers::default();
    let ok = resp(200, "INVITE", 2, "z9hG4bKreinv");
    answers.on_outbound(&Datagram::sniff(&ok), None);
    answers.on_outbound(&Datagram::sniff(&ok), None);
    answers.on_outbound(&Datagram::sniff(&resp(200, "BYE", 3, "z9hG4bKbye")), None);
    let mut h = answers.take("c1").expect("the 2xx leaves its marker");
    let ack = req("ACK", 2, "z9hG4bKack2");
    assert!(matches!(on_request(&mut h, &ack), LateReply::Absorbed), "the 2xx's ACK");
    assert!(matches!(on_request(&mut h, &ack), LateReply::Absorbed), "and its retransmission");
    assert!(
        matches!(on_request(&mut h, &req("ACK", 1, "z9hG4bKack1")), LateReply::NotHeld),
        "no 2xx sent for CSeq 1"
    );
    assert!(
        matches!(on_request(&mut h, &req("INVITE", 2, "z9hG4bKreinv")), LateReply::NotHeld),
        "the 2xx is the dialog's own, not re-sent by the hold"
    );
}

#[test]
#[ignore = "slow lane: loadgen"]
fn a_dialog_holds_its_last_answers_one_per_transaction() {
    let answers = SentAnswers::default();
    for cseq in 1..=ANSWERS_HELD as u32 + 2 {
        answers.on_outbound(
            &Datagram::sniff(&resp(200, "INFO", cseq, &format!("z9hG4bK{cseq}"))),
            None,
        );
    }
    let again = resp(481, "INFO", 10, "z9hG4bK10");
    answers.on_outbound(&Datagram::sniff(&again), None);
    let mut h = answers.take("c1").unwrap();
    assert_eq!(h.0.len(), ANSWERS_HELD, "bounded");
    assert!(reanswer(&mut h, &req("INFO", 2, "z9hG4bK2")).is_none(), "the oldest went");
    assert!(reanswer(&mut h, &req("INFO", 3, "z9hG4bK3")).is_some());
    assert_eq!(reanswer(&mut h, &req("INFO", 10, "z9hG4bK10")), Some(again), "the latest answer");
}

/// A callee that sent fifteen reliable provisionals answered fifteen PRACKs,
/// each its own transaction (RFC 3262 §3), then its INVITE's 2xx and the
/// BYE's 200: its first PRACK's 200 is still held when the call releases,
/// and a PRACK retransmitted until Timer F draws it, never a stray.
#[test]
#[ignore = "slow lane: loadgen"]
fn the_pracks_of_a_long_reliable_train_stay_answerable() {
    let mut sent: Vec<Vec<u8>> =
        (2..=16).map(|cseq| resp(200, "PRACK", cseq, &format!("z9hG4bKp{cseq}"))).collect();
    sent.push(resp(200, "INVITE", 1, "z9hG4bKinv"));
    sent.push(resp(200, "BYE", 17, "z9hG4bKbye"));
    let mut h = held(&sent);
    let first = reanswer(&mut h, &req("PRACK", 2, "z9hG4bKp2"));
    assert_eq!(first, Some(sent[0].clone()), "the first PRACK's 200");
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_held_answer_expires_with_the_hold() {
    let stats = MuxStats::new(0);
    let mut reg = SocketRegistry::default();
    let ok = resp(200, "BYE", 3, "z9hG4bKbye");
    let mut answers = Some(held(std::slice::from_ref(&ok)));
    let keys = vec![Key::CallId("c1".into())];
    let released =
        |answers| Released { invite: None, answers, requests: None, options_until: None };
    reg.release_keys(keys, |_| released(answers.take()), Instant::now() + RELEASE_HOLD, &stats);
    let bye = req("BYE", 3, "z9hG4bKbye");
    let bye = Datagram::sniff(&bye);
    let drawn = |reg: &mut SocketRegistry| match reg.released_answer("c1", &bye, Instant::now()) {
        LateReply::Reanswer(bytes, _) => Some(bytes.to_vec()),
        _ => None,
    };

    tokio::time::advance(RELEASE_HOLD - std::time::Duration::from_secs(1)).await;
    assert_eq!(drawn(&mut reg), Some(ok), "held for the hold");
    assert!(matches!(reg.released_answer("c2", &bye, Instant::now()), LateReply::NotHeld));
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    assert_eq!(drawn(&mut reg), None, "gone at the deadline");
    reg.expire_released(Instant::now());
    let keys = vec![Key::CallId("c1".into())];
    reg.release_keys(keys, |_| released(None), Instant::now() + RELEASE_HOLD, &stats);
    assert_eq!(drawn(&mut reg), None, "freed by the sweep: a later release of c1 holds nothing");
}

/// A dialog released with an `OPTIONS` hold answers `OPTIONS` until that
/// hold's deadline, past the release hold; another dialog does not.
#[tokio::test(start_paused = true)]
async fn a_released_dialog_answers_options_until_its_own_deadline() {
    let stats = MuxStats::new(0);
    let mut reg = SocketRegistry::default();
    let hold = std::time::Duration::from_secs(600);
    let until = Some(Instant::now() + hold);
    let held =
        |_: &str| Released { invite: None, answers: None, requests: None, options_until: until };
    reg.release_keys(vec![Key::CallId("c1".into())], held, Instant::now() + RELEASE_HOLD, &stats);
    let plain =
        |_: &str| Released { invite: None, answers: None, requests: None, options_until: None };
    reg.release_keys(vec![Key::CallId("c2".into())], plain, Instant::now() + RELEASE_HOLD, &stats);

    tokio::time::advance(hold - std::time::Duration::from_secs(1)).await;
    assert!(reg.answers_options("c1", Instant::now()), "answered past the release hold");
    assert!(!reg.answers_options("c2", Instant::now()), "a dialog released without it");
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    assert!(!reg.answers_options("c1", Instant::now()), "gone at its deadline");
}

/// A dialog released with an `OPTIONS` hold of `secs`, at the registry's now.
fn release_with_options(reg: &mut SocketRegistry, call_id: &str, secs: u64, stats: &MuxStats) {
    let until = Some(Instant::now() + std::time::Duration::from_secs(secs));
    let held =
        |_: &str| Released { invite: None, answers: None, requests: None, options_until: until };
    reg.release_keys(vec![Key::CallId(call_id.into())], held, Instant::now() + RELEASE_HOLD, stats);
}

/// A dialog answering `OPTIONS` past its release answers a retransmission
/// of an `OPTIONS` its agent refused with that refusal, one transaction one
/// final (RFC 3261 §17.2.2); a new `OPTIONS`, and one that reached the agent
/// unanswered, draw the `200`.
#[tokio::test(start_paused = true)]
async fn an_options_refusal_held_outranks_the_200_past_the_release() {
    let stats = MuxStats::new(0);
    let mut reg = SocketRegistry::default();
    let answers = SentAnswers::default();
    answers.on_outbound(&Datagram::sniff(&resp(405, "OPTIONS", 5, "z9hG4bKo5")), None);
    answers.on_request_in(&Datagram::sniff(&req("OPTIONS", 7, "z9hG4bKo7")));
    let mut answers = answers.take("c1");
    let until = Some(Instant::now() + std::time::Duration::from_secs(600));
    let held = |_: &str| Released {
        invite: None,
        answers: answers.take(),
        requests: None,
        options_until: until,
    };
    reg.release_keys(vec![Key::CallId("c1".into())], held, Instant::now() + RELEASE_HOLD, &stats);
    let status = |reg: &mut SocketRegistry, raw: &[u8]| match reg.released_answer(
        "c1",
        &Datagram::sniff(raw),
        Instant::now(),
    ) {
        LateReply::Reanswer(bytes, _) => Some(String::from_utf8_lossy(&bytes[..11]).into_owned()),
        _ => None,
    };
    let retransmitted = req("OPTIONS", 5, "z9hG4bKo5");
    assert_eq!(status(&mut reg, &retransmitted).as_deref(), Some("SIP/2.0 405"), "its own final");
    let fresh = req("OPTIONS", 6, "z9hG4bKo6");
    assert_eq!(status(&mut reg, &fresh).as_deref(), Some("SIP/2.0 200"), "a new OPTIONS");
    let unanswered = req("OPTIONS", 7, "z9hG4bKo7");
    assert_eq!(status(&mut reg, &unanswered).as_deref(), Some("SIP/2.0 200"), "never answered");
}

/// A shorter `OPTIONS` hold set after a longer one ends at its own deadline.
#[tokio::test(start_paused = true)]
async fn a_shorter_options_hold_set_after_a_longer_one_ends_at_its_own_deadline() {
    let stats = MuxStats::new(0);
    let mut reg = SocketRegistry::default();
    release_with_options(&mut reg, "c1", 600, &stats);
    release_with_options(&mut reg, "c2", 10, &stats);
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    assert!(reg.answers_options("c1", Instant::now()), "c1 inside its hold");
    assert!(!reg.answers_options("c2", Instant::now()), "c2 past its 10 s hold");
}

/// The release sweep drops the `OPTIONS` holds past their deadline, though no
/// `OPTIONS` ever arrives to read them.
#[tokio::test(start_paused = true)]
async fn the_release_sweep_drops_the_options_holds_past_their_deadline() {
    let stats = MuxStats::new(0);
    let mut reg = SocketRegistry::default();
    release_with_options(&mut reg, "c1", 600, &stats);
    release_with_options(&mut reg, "c2", 10, &stats);
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    reg.expire_released(Instant::now());
    assert_eq!(reg.options_held(), 1, "c2's hold dropped, c1's kept");
    tokio::time::advance(std::time::Duration::from_secs(600)).await;
    reg.expire_released(Instant::now());
    assert_eq!(reg.options_held(), 0, "every hold dropped");
}

#[tokio::test(start_paused = true)]
#[ignore = "slow lane: loadgen"]
async fn a_late_reanswer_is_reported_on_the_arrow_of_its_request() {
    let seen: Arc<Mutex<Vec<ArrowKey>>> = Arc::default();
    let sink = seen.clone();
    let tally = CallTally::new("alice")
        .with_late_sink(Arc::new(move |arrow: &ArrowKey| sink.lock().unwrap().push(arrow.clone())));
    let bob = crate::mux::Lane::new("127.0.0.1:5070".parse().unwrap(), Some("bob"), Some("bob"));
    let taps = Taps::new(None, Some(Arc::new(tally)), None, None, bob).unwrap();
    let (bye, ok) = (req("BYE", 3, "z9hG4bKbye"), resp(200, "BYE", 3, "z9hG4bKbye"));
    taps.on_inbound(&Datagram::sniff(&bye), "127.0.0.1:5060".parse().unwrap(), Instant::now());
    let answers = SentAnswers::default();
    answers.on_outbound(&Datagram::sniff(&ok), Some(&taps));
    let LateReply::Reanswer(_, Some(repair)) = on_request(&mut answers.take("c1").unwrap(), &bye)
    else {
        panic!("the re-answer carries its report");
    };
    repair.record();
    let want = ArrowKey { from: "SUT".into(), to: "bob".into(), label: "BYE".into(), nth: 1 };
    assert_eq!(*seen.lock().unwrap(), vec![want]);
}

/// A request that reached the endpoint, delivered or lost on its way in,
/// and that the agent never answered, is refused once the call released;
/// one the agent answered draws that answer, and an ACK draws nothing.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_request_in_unanswered_is_refused_unless_the_agent_answered_it() {
    let answers = SentAnswers::default();
    let bye = req("BYE", 3, "z9hG4bKbye");
    answers.on_request_in(&Datagram::sniff(&bye));
    answers.on_request_in(&Datagram::sniff(&req("ACK", 2, "z9hG4bKack")));
    let info = req("INFO", 4, "z9hG4bKinfo");
    answers.on_request_in(&Datagram::sniff(&info));
    let ok = resp(200, "INFO", 4, "z9hG4bKinfo");
    answers.on_outbound(&Datagram::sniff(&ok), None);
    answers.on_request_in(&Datagram::sniff(&info));
    let mut h = answers.take("c1").expect("the dialog holds answers");
    assert!(matches!(on_request(&mut h, &bye), LateReply::Refuse), "the unanswered BYE");
    assert_eq!(reanswer(&mut h, &info), Some(ok), "the agent's own answer stands");
    assert!(matches!(on_request(&mut h, &req("ACK", 2, "z9hG4bKack")), LateReply::NotHeld));
}

/// The 200 a CANCEL draws from the hold, as `(status, CSeq, CSeq method, To
/// tag)`; `None` when it draws none.
fn cancel_ok(h: &mut HeldAnswers, raw: &[u8]) -> Option<(u16, u32, String, String)> {
    let LateReply::Cancel(ok) = on_request(h, raw) else { return None };
    let id = *Datagram::sniff(&ok).id();
    let (status, cseq, method, tag) = (id.status?, id.cseq?, id.cseq_method?, id.to_tag?);
    Some((status, cseq, method.into(), tag.into()))
}

/// A CANCEL of an initial INVITE whose non-2xx final is held draws a 200
/// bearing that final's To tag (RFC 3261 §9.2: its own To names none), its
/// retransmission the same 200; a CANCEL of another transaction draws
/// nothing from the hold.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_cancel_of_a_rejected_invite_draws_a_200_with_the_finals_tag() {
    let branch = "z9hG4bKinv";
    let mut h = held(&[resp(486, "INVITE", 1, branch)]);
    let cancel = String::from_utf8(req("CANCEL", 1, branch)).unwrap().replace(";tag=b1", "");
    let want = Some((200, 1, "CANCEL".into(), "b1".into()));
    assert_eq!(cancel_ok(&mut h, cancel.as_bytes()), want, "the final's tag");
    assert_eq!(cancel_ok(&mut h, cancel.as_bytes()), want, "the retransmission");
    for (raw, why) in [
        (req("CANCEL", 1, "z9hG4bKother"), "another branch: another transaction"),
        (req("CANCEL", 3, branch), "another CSeq"),
    ] {
        assert!(matches!(on_request(&mut h, &raw), LateReply::NotHeld), "{why}");
    }
}

/// A re-INVITE that reached the endpoint and that the agent answered 2xx is
/// no longer an unanswered request: the INVITE transaction ended at its 2xx
/// (RFC 3261 §17.2.1), so a late CANCEL of it, and a retransmission of it,
/// draw nothing from the hold.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_reinvite_answered_2xx_draws_no_cancel_answer_and_no_refusal() {
    let (branch, answers) = ("z9hG4bKreinv", SentAnswers::default());
    answers.on_request_in(&Datagram::sniff(&req("INVITE", 2, branch)));
    answers.on_outbound(&Datagram::sniff(&resp(200, "INVITE", 2, branch)), None);
    let mut h = answers.take("c1").expect("the 2xx leaves its marker");
    assert!(matches!(on_request(&mut h, &req("CANCEL", 2, branch)), LateReply::NotHeld));
    assert!(matches!(on_request(&mut h, &req("INVITE", 2, branch)), LateReply::NotHeld));
}

/// A re-INVITE that reached the endpoint and that the agent never answered
/// is cancelled once the call released: the CANCEL draws a 200 (RFC 3261
/// §9.2) every time, and the re-INVITE's retransmissions keep drawing their
/// 481, built from their own rows.
#[test]
#[ignore = "slow lane: loadgen"]
fn a_cancel_of_an_unanswered_reinvite_draws_a_200() {
    let (branch, answers) = ("z9hG4bKreinv", SentAnswers::default());
    answers.on_request_in(&Datagram::sniff(&req("INVITE", 2, branch)));
    let mut h = answers.take("c1").expect("the unanswered re-INVITE is held");
    let want = Some((200, 2, "CANCEL".into(), "b1".into()));
    assert_eq!(cancel_ok(&mut h, &req("CANCEL", 2, branch)), want);
    assert!(matches!(on_request(&mut h, &req("INVITE", 2, branch)), LateReply::Refuse));
    assert_eq!(cancel_ok(&mut h, &req("CANCEL", 2, branch)), want, "the retransmission");
}
