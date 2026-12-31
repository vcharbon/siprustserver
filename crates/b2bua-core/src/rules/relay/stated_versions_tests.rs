//! Which versions a leg's peer states count as stated, and which of them a far
//! party's next description passes (RFC 3264 §8).

use call::Call;
use sip_message::parser::custom::CustomParser;
use sip_message::{parse_origin, SipMessage, SipParser};

use super::{note_stated, passes_unseen};
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::test_call::{invite, src};

fn call() -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    build_initial_call(&invite("sdp"), src(), &config, &mut sip_ids::TurnIds::fixed(1), 0)
}

/// A description of `user`'s session at `version`.
fn sdp(user: &str, version: u64) -> String {
    format!(
        "v=0\r\no={user} 1 {version} IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
         m=audio 10000 RTP/AVP 0\r\n"
    )
}

/// A message opening with `first`, of a `method` transaction, carrying `body`.
fn message(first: &str, method: &str, body: &str) -> SipMessage {
    let raw = format!(
        "{first}\r\nContact: <sip:a@192.0.2.1>\r\n\
         Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-{method}\r\n\
         From: <sip:a@192.0.2.1>;tag=a\r\nTo: <sip:b@192.0.2.100>;tag=b\r\n\
         Call-ID: c\r\nCSeq: 7 {method}\r\nMax-Forwards: 70\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    CustomParser::new().parse(raw.as_bytes()).expect("a well-formed message")
}

/// The caller's peer sends an UPDATE describing `body`.
fn updates(call: &mut Call, body: &str) {
    note_stated(call, "a", &message("UPDATE sip:b@192.0.2.100 SIP/2.0", "UPDATE", body));
}

/// Whether `user`'s description at `now`, going to a peer that holds `held`,
/// passes a version noted on the caller's leg.
fn passes(call: &Call, user: &str, held: u64, now: u64) -> bool {
    let origin = |version| parse_origin(sdp(user, version).as_bytes()).expect("an origin");
    passes_unseen(&call.a_leg.sdp_facts.stated_versions, &origin(held), &origin(now))
}

/// Versions received in any order, one of them twice (a retransmission): only
/// one stated between the held version and the leaving one counts, neither of
/// those two themselves.
#[test]
fn only_a_version_stated_between_the_two_is_passed() {
    for received in [[1, 2, 4, 4], [4, 2, 1, 2]] {
        let mut c = call();
        for version in received {
            updates(&mut c, &sdp("alice", version));
        }
        assert!(passes(&c, "alice", 1, 4), "{received:?}: version 2 was stated");
        assert!(!passes(&c, "alice", 2, 4), "{received:?}: version 3 is her own skip");
        assert!(!passes(&c, "alice", 4, 4), "{received:?}: the held version again");
    }
}

/// Two forks answer behind one leg: a version of one, spent before the other
/// speaks, still counts in its own session, and in no other.
#[test]
fn each_session_of_a_leg_keeps_its_own_versions() {
    let mut c = call();
    for (user, version) in [("first", 1), ("first", 2), ("second", 1), ("first", 3)] {
        updates(&mut c, &sdp(user, version));
    }
    assert!(passes(&c, "first", 1, 3));
    assert!(!passes(&c, "second", 1, 3));
}

/// An origin line at the bound on a line is kept; one past it, its two
/// versions with it, is not, and the sessions already kept stand.
#[test]
fn an_origin_line_past_the_bound_on_a_line_is_not_kept() {
    let bound = sip_message::DescriptionBound::DEFAULT.line_bytes;
    let around = " 1 1 IN IP4 192.0.2.1".len();
    for (value_bytes, kept) in [(bound, true), (bound + 1, false)] {
        let user = "u".repeat(value_bytes - around);
        let mut c = call();
        for version in [1, 2, 3] {
            updates(&mut c, &sdp("alice", version));
            updates(&mut c, &sdp(&user, version));
        }
        assert_eq!(passes(&c, &user, 1, 3), kept, "an origin value of {value_bytes} bytes");
        assert!(passes(&c, "alice", 1, 3), "the session beside it");
    }
}

/// A peer that opens a new session in every description leaves a bounded
/// record, its latest sessions kept.
#[test]
fn a_new_session_in_every_description_keeps_the_latest() {
    let mut c = call();
    for n in 0..100 {
        updates(&mut c, &sdp(&format!("user{n}"), 2));
    }
    assert_eq!(c.a_leg.sdp_facts.stated_versions.len(), super::MAX_SESSIONS);
    assert!(passes(&c, "user99", 1, 3));
    assert!(!passes(&c, "user0", 1, 3));
}

/// A description counts where it takes part in an offer/answer exchange: in a
/// provisional or a 2xx, not in a final of 300 or more (RFC 3261 §21.4.26) nor
/// in a method that negotiates nothing.
#[test]
fn only_a_description_of_an_exchange_counts() {
    for (first, method, counts) in [
        ("SIP/2.0 183 Session Progress", "INVITE", true),
        ("SIP/2.0 200 OK", "PRACK", true),
        ("SIP/2.0 488 Not Acceptable Here", "INVITE", false),
        ("SIP/2.0 200 OK", "OPTIONS", false),
        ("MESSAGE sip:b@192.0.2.100 SIP/2.0", "MESSAGE", false),
    ] {
        let mut c = call();
        note_stated(&mut c, "a", &message(first, method, &sdp("alice", 2)));
        assert_eq!(passes(&c, "alice", 1, 3), counts, "{first}, {method}");
    }
}
