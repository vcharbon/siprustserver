//! Each message a call may lose by name, lost on each leg: the call ends as
//! it is owed, and every net passes it.

use std::ops::Range;

use b2bua_harness::{ALICE_PORT, BOB_PORT};
use callfuzz::out::{Datagram, Fault};
use callfuzz::Dim;
use sip_message::sniff;
use sip_net_testkit::{Named, NamedLoss};

use super::faults::Faults;
use super::shape::Family;
use super::{fuzz_one, lane_config};

/// The calls drawn for one message, at most, before one that sends it.
const TRIES: usize = 40;

/// The start line and the CSeq method `message` goes by on the wire: a request
/// method, or a range of statuses.
fn on_the_wire(message: Named) -> (Result<&'static str, Range<u16>>, &'static str) {
    match message {
        Named::Invite | Named::Reinvite => (Ok("INVITE"), "INVITE"),
        Named::Trying => (Err(100..101), "INVITE"),
        Named::Reliable18x => (Err(101..200), "INVITE"),
        Named::Prack => (Ok("PRACK"), "PRACK"),
        Named::PrackOk => (Err(200..300), "PRACK"),
        Named::Answer => (Err(200..300), "INVITE"),
        Named::Refusal => (Err(300..700), "INVITE"),
        Named::AnswerAck | Named::RefusalAck => (Ok("ACK"), "ACK"),
        Named::Cancel => (Ok("CANCEL"), "CANCEL"),
        Named::Bye => (Ok("BYE"), "BYE"),
    }
}

/// `at` in `sent` is the first copy of `lost.message`, on its leg.
fn assert_is_the_named_one(lost: NamedLoss, sent: &[Datagram], at: usize) {
    let gone = &sent[at];
    let port = if lost.leg.is_none() { ALICE_PORT } else { BOB_PORT };
    assert!(gone.src.port() == port || gone.dst.port() == port, "{lost:?} on another leg");
    let id = sniff::identity(&gone.raw);
    let (start, method) = on_the_wire(lost.message);
    let named = match start {
        Ok(request) => id.method == Some(request),
        Err(codes) => id.status.is_some_and(|status| codes.contains(&status)),
    };
    assert!(named && id.cseq_method == Some(method), "{lost:?} lost another message: {id:?}");
    let copy = |d: &&Datagram| (d.src, d.dst, &d.raw) == (gone.src, gone.dst, &gone.raw);
    assert_eq!(sent[..at].iter().filter(copy).count(), 0, "{lost:?} lost a later copy");
}

/// Of calls drawn to lose `lost` on a network that loses nothing else, the
/// first that sends it loses its first copy alone, and it passes, as each call before
/// it does; one whose draw says it sends none loses none.
fn a_call_recovers(lost: NamedLoss) {
    let config = lane_config(1).with(Dim::LostMessage, 100);
    let seeds = (0..).map(|n| config.seed_of(&format!("lost-{n}")));
    let drawing = seeds.filter(|seed| callfuzz::lost_message(*seed, &config) == Some(lost));
    for seed in drawing.take(TRIES) {
        let judged = fuzz_one(Family::Cell, config, Faults::default(), 0, seed);
        assert!(judged.findings.is_empty(), "{lost:?}, {seed:#018x}: {:?}", judged.findings);
        let sent = &judged.call.datagrams;
        let gone = |&at: &usize| sent[at].fault == Some(Fault::Dropped);
        let dropped: Vec<usize> = (0..sent.len()).filter(gone).collect();
        if judged.draw.ends_with(":unsent") {
            assert!(dropped.is_empty(), "{seed:#018x} sends one: {}", judged.draw);
        }
        if let Some(&at) = dropped.first() {
            assert_eq!(dropped.len(), 1, "{lost:?}, {seed:#018x}");
            assert_is_the_named_one(lost, sent, at);
            return;
        }
    }
    panic!("none of {TRIES} calls sent it: {lost:?}");
}

#[test]
fn a_call_recovers_each_message_lost_on_the_caller_s_leg() {
    for message in Named::ALL {
        a_call_recovers(NamedLoss { message, leg: None });
    }
}

#[test]
fn a_call_recovers_each_message_lost_on_the_callee_s_leg() {
    for message in Named::ALL {
        a_call_recovers(NamedLoss { message, leg: Some("bob") });
    }
}
