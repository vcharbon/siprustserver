//! What a worker seals of the messages it receives, and how long it holds
//! the keys they state.

use b2bua_core::anchor::{grant_session, owe_session, CallAnchor, PartyKey};
use call::{Repeated, RetainedEmission};
use sip_message::sdp_sealed::CryptoLine;
use sip_message::SipParser;

use super::*;
use crate::router::test_support::answered;

const SHA1_80: &str = "AES_CM_128_HMAC_SHA1_80";

/// The parameters of a test key for [`SHA1_80`], every octet `octet`.
fn params(octet: u8) -> String {
    let key = MasterKey::new(Suite::AesCm128HmacSha1_80, &[octet; 16], &[octet; 14]).unwrap();
    sdes::write(&key).as_str().to_string()
}

/// An INFO stating each of `lines`, as it arrived.
fn arrived(lines: &[String]) -> (Box<SipMessage>, Bytes) {
    let body: String = lines.iter().map(|line| format!("{line}\r\n")).collect();
    let raw = format!(
        "INFO sip:b2bua@127.0.0.2:5080 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.9;branch=z9hG4bK-i\r\n\
         Max-Forwards: 70\r\nFrom: <sip:alice@example.com>;tag=alicetag\r\n\
         To: <sip:bob@example.com>;tag=b2b-tag\r\nCall-ID: c@h\r\nCSeq: 2 INFO\r\n\
         Content-Type: application/sdp\r\nl: {}\r\n\r\n{body}",
        body.len()
    );
    let message = sip_message::CustomParser::new().parse(raw.as_bytes()).unwrap();
    (Box::new(message), raw.into())
}

fn keys() -> Arc<Keys> {
    Arc::new(Keys::drawn(&IdGen::seeded(7)))
}

/// The sealed lines of the message `lines` arrived in, and what it states.
fn sealed(keys: &Keys, lines: &[String]) -> (Vec<CryptoLine>, Arc<StatedKeys>) {
    let (mut message, mut datagram) = arrived(lines);
    let stated = keys.seal(&mut message, &mut datagram).unwrap().expect("a message with keys");
    assert_eq!(body_of(&datagram), Some(&**message.body()), "one body in both");
    let length = format!("\r\nl: {}\r\n", message.body().len());
    for image in [&datagram, message.image()] {
        let text = String::from_utf8_lossy(image);
        assert!(text.contains(&length), "the length restated: {text}");
        assert!(!text.contains("inline:"), "{text}");
    }
    let text = String::from_utf8_lossy(message.body()).into_owned();
    let lines = text.lines().filter_map(|line| CryptoLine::read(line.strip_prefix("a=crypto:")?));
    (lines.collect(), stated)
}

fn offered(tag: u32, params: &str) -> String {
    format!("a=crypto:{tag} {SHA1_80} {params}")
}

/// One key has one handle, on one worker; what is stated beside it changes
/// the handle and not the key it is of.
#[test]
fn a_key_has_one_handle_and_another_on_another_worker() {
    let worker = keys();
    let with_lifetime = format!("{}|2^20", params(1));
    let lines = [offered(1, &params(1)), offered(2, &params(2)), offered(3, &with_lifetime)];
    let (first, _) = sealed(&worker, &lines);
    let (again, _) = sealed(&worker, &lines);
    assert_eq!(first, again);
    let handles: Vec<KeyHandle> = first.iter().map(|line| line.key.unwrap()).collect();
    assert!(!handles[0].is_same_key(&handles[1]));
    assert!(handles[0].is_same_key(&handles[2]) && handles[0] != handles[2]);
    let other = Keys::drawn(&IdGen::seeded(8));
    let (elsewhere, _) = sealed(&other, &lines);
    assert!(!elsewhere[0].key.unwrap().is_same_key(&handles[0]));
}

/// A handle a peer writes itself, one of a key held here, is refused.
#[test]
fn a_forged_handle_is_refused() {
    let worker = keys();
    let (hers, _) = sealed(&worker, &[offered(1, &params(1))]);
    let (forged, stated) = sealed(&worker, &[hers[0].to_string()]);
    let why = Err(RefusedKey::Form);
    assert_eq!(forged, [CryptoLine { tag: "1".into(), suite: SHA1_80.into(), key: why }]);
    assert!(stated.0.is_empty());
}

#[test]
fn a_key_not_taken_says_why() {
    let suite = |name: &str| format!("a=crypto:1 {name} {}", params(1));
    let short = "inline:AAAA".to_string();
    let rows = [
        (suite("AES_CM_128_HMAC_SHA1_32"), RefusedKey::Suite),
        (offered(1, &short), RefusedKey::Key),
        (offered(1, &format!("{} UNENCRYPTED_SRTP", params(1))), RefusedKey::SessionParameter),
        (offered(1, &format!("{};{}", params(1), params(2))), RefusedKey::Form),
    ];
    for (line, why) in rows {
        let (lines, stated) = sealed(&keys(), std::slice::from_ref(&line));
        assert_eq!((lines[0].key, stated.0.len()), (Err(why), 0), "{line}");
    }
}

#[test]
fn a_message_of_too_many_keys_has_the_first_taken() {
    let lines: Vec<String> = (1..=20).map(|n: u8| offered(n.into(), &params(n))).collect();
    let (lines, stated) = sealed(&keys(), &lines);
    let taken = lines.iter().filter(|line| line.key.is_ok()).count();
    assert_eq!((lines.len(), taken, stated.0.len()), (20, KEYS_A_MESSAGE, KEYS_A_MESSAGE));
    assert_eq!(lines[KEYS_A_MESSAGE].key, Err(RefusedKey::TooMany));
}

#[test]
fn a_message_that_states_no_key_stays_as_it_is() {
    let (mut message, mut datagram) = arrived(&["m=audio 5004 RTP/SAVP 0".to_string()]);
    let (image, raw) = (message.image().clone(), datagram.clone());
    assert!(keys().seal(&mut message, &mut datagram).unwrap().is_none());
    assert_eq!((message.image(), datagram), (&image, raw));
}

/// `call` keeping a message that states `line` to repeat it.
fn keeping(mut call: Call, line: &CryptoLine) -> Call {
    let image = format!("SIP/2.0 200 OK\r\n\r\n{line}\r\n").into_bytes();
    let to = ("10.0.0.9".to_string(), 5060);
    let kept = RetainedEmission::on_trigger(image, to, Repeated::response("INFO", 200));
    call.answered.push(call::AnsweredRequest::new("INFO", "z9hG4bK-i", Some(kept), 0));
    call
}

/// Of the keys a turn's message states the table keeps those the landed
/// record names, for as long as it does, and none past the turn that no
/// commit took; a grant of the relay's stays until the release.
#[test]
fn the_parties_keys_are_held_while_the_record_names_them() {
    let worker = keys();
    let mut call = answered("w0", "w1", "keys");
    let (lines, stated) = sealed(&worker, &[offered(1, &params(1)), offered(2, &params(2))]);
    let naming = keeping(call.clone(), &lines[1]);
    worker.settle(&naming);
    assert_eq!(worker.held(), 0, "no session owed");
    owe_session(&mut call, "pair-a");
    let naming = keeping(call.clone(), &lines[1]);

    drop(worker.heard(&call.call_ref, stated.clone()));
    assert_eq!(worker.held(), 0, "a turn that landed nothing");
    let turn = worker.heard(&call.call_ref, stated.clone());
    worker.settle(&naming);
    worker.settle(&naming);
    drop(turn);
    assert_eq!(worker.held(), 1, "the key named, once");
    let ours = MasterKey::new(Suite::AeadAes128Gcm, &[9; 16], &[9; 12]).unwrap();
    worker.grant(session_name(&call), AnchorSideId::Callee, &Arc::new(ours));
    worker.settle(&naming);
    assert_eq!(worker.held(), 2);
    worker.settle(&call);
    assert_eq!(worker.held(), 1, "no longer named");
    worker.forget(session_name(&call));
    assert_eq!(worker.held(), 0);

    let mut ended = naming;
    ended.state = CallModelState::Terminated;
    let _turn = worker.heard(&call.call_ref, Arc::default());
    worker.settle(&ended);
    assert_eq!(worker.held(), 0, "a call that ended takes no key");
}

/// A record that names more of the parties' keys than a session holds leaves
/// out the oldest it does not speak under: a key in effect stays held, were it
/// the first or the last of them.
#[test]
fn a_key_in_effect_is_held_past_the_bound_of_a_session() {
    let worker = keys();
    for in_effect in [79, 0] {
        let mut call = answered("w0", "w1", &format!("bound-{in_effect}"));
        let mut lines = Vec::new();
        for message in 0..5u8 {
            let octets = message * 16 + 1..=message * 16 + 16;
            let stating: Vec<String> = octets.map(|n| offered(n.into(), &params(n))).collect();
            let (sealed, stated) = sealed(&worker, &stating);
            for line in &sealed {
                call = keeping(call, line);
            }
            lines.extend(sealed);
            let party = lines.get(in_effect).unwrap_or(&lines[lines.len() - 1]).key.unwrap();
            speaking_under(&mut call, party);
            let _turn = worker.heard(&call.call_ref, stated);
            worker.settle(&call);
        }
        let session = session_name(&call);
        let held = |line: &CryptoLine| {
            let table = worker.table();
            table.sessions[session].iter().any(|held| held.handle == line.key.unwrap())
        };
        assert!(held(&lines[in_effect]), "key {in_effect}, in effect, is not held");
        assert_eq!(lines.iter().filter(|line| held(line)).count(), KEYS_A_SESSION);
        assert!(lines[65..].iter().all(held), "the last message's keys are held");
    }
}

/// `call`, whose caller speaks under `party`.
fn speaking_under(call: &mut Call, party: KeyHandle) {
    let at = "192.0.2.4:30000".parse().unwrap();
    let mut anchor = CallAnchor::granted(at, at).with_keys(AnchorSideId::Caller, Vec::new());
    let line = PartyKey { tag: 1, suite: SrtpSuite::AesCm128HmacSha1_80, handle: party };
    anchor.caller.secured.as_mut().unwrap().in_use = Some(line);
    owe_session(call, "pair-a");
    grant_session(call, "pair-a", &anchor);
}

/// The caller's INVITE is no message the call repeats, and the record keeps
/// its description for the call's life: the key it names stays held.
#[test]
fn a_key_the_callers_invite_names_is_held_while_the_call_stands() {
    let worker = keys();
    let mut call = answered("w0", "w1", "invite");
    owe_session(&mut call, "pair-a");
    let (lines, stated) = sealed(&worker, &[offered(1, &params(1))]);
    call.a_leg_invite.body = format!("v=0\r\n{}\r\n", lines[0]).into_bytes();
    let turn = worker.heard(&call.call_ref, stated);
    worker.settle(&call);
    drop(turn);
    worker.settle(&call);
    assert_eq!(worker.held(), 1);
}

#[test]
fn a_debug_print_of_what_a_message_states_holds_no_key() {
    let (_, stated) = sealed(&keys(), &[offered(1, &params(1))]);
    let printed = format!("{stated:?}");
    let secret = params(1);
    assert!(!printed.contains(secret.strip_prefix("inline:").unwrap()), "{printed}");
}

/// A key granted stays until a record first names it, and from then on for as
/// long as one does: a renewed side's old key goes with the last message kept
/// that states it.
#[test]
fn a_key_granted_goes_once_no_record_names_it_any_more() {
    let worker = keys();
    let mut call = answered("w0", "w1", "renewed");
    owe_session(&mut call, "pair-a");
    let ours = MasterKey::new(Suite::AesCm128HmacSha1_80, &[9; 16], &[9; 14]).unwrap();
    let handle = worker.grant(session_name(&call), AnchorSideId::Callee, &Arc::new(ours));
    let line = CryptoLine { tag: "1".into(), suite: SHA1_80.into(), key: Ok(handle) };
    worker.settle(&call);
    assert_eq!(worker.held(), 1, "granted, its turn not landed");
    worker.settle(&keeping(call.clone(), &line));
    assert_eq!(worker.held(), 1, "named");
    worker.settle(&call);
    assert_eq!(worker.held(), 0, "named no more");
}

/// Octets past the body a datagram's message declares (RFC 3261 §18.3) are
/// no part of it, and are not kept beside it: no key they state is traced,
/// whether the message states one or not.
#[test]
fn what_follows_a_message_in_its_datagram_is_not_kept() {
    let worker = keys();
    for lines in [vec![], vec![offered(1, &params(1))]] {
        let (_, alone) = arrived(&lines);
        let follows = format!("{}\r\n", offered(1, &params(2)));
        let mut datagram: Bytes = [&alone[..], follows.as_bytes()].concat().into();
        let read = sip_message::CustomParser::new().parse(&datagram).unwrap();
        let mut message = Box::new(read);
        worker.seal(&mut message, &mut datagram).unwrap();
        let kept = String::from_utf8_lossy(&datagram);
        assert!(!kept.contains("inline:"), "a key past the message is kept");
        assert_eq!(body_of(&datagram), Some(&**message.body()), "the message alone");
    }
}
