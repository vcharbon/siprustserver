//! Each command about a secured side is the sequence of requests the relay was
//! proved by, byte for byte, and the keys it grants are the port's answer.

use std::sync::Arc;

use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorSideId, Answer, Direction, Far, MediaSource,
    Open, RelayKey, Release, Renew, SrtpSuite,
};
use srtp::MasterKey;

use crate::keyed::{
    bodies, closed, granted, key, keyed, line, lines, nobody, opening, params, party, plain,
    renewal, request, scripted, OF_ALL, OF_GCM, OF_SHA1, SESSION,
};
use crate::relay::{at, Bench, OK, UNKNOWN};

const ALL: [SrtpSuite; 3] = SrtpSuite::ALL;
const SHA1: SrtpSuite = SrtpSuite::AesCm128HmacSha1_80;
const GCM: [SrtpSuite; 2] = [SrtpSuite::AeadAes256Gcm, SrtpSuite::AeadAes128Gcm];
const AVP: &str = "RTP/AVP";
const SAVP: &str = "RTP/SAVP";
/// The relay's port facing the caller, then the callee.
const AT_CALLER: u16 = 43210;
const AT_CALLEE: u16 = 41234;
const CORE: &str = "203.0.113.61:16000";
const P: &str = "203.0.113.62:17000";
const NEXT: &str = "203.0.113.63:18000";
const RELEASED: &str = "d4:tagsde6:result2:oke";

async fn open(bench: &Bench, open: Open, replies: [String; 2]) -> (AnchorGrant, Vec<String>) {
    let port = bench.port.clone();
    let (grant, sent) = scripted(bench, async move { port.open(&open).await }, &replies).await;
    (grant.expect("an answered opening").expect("a grant"), bodies(&sent))
}

/// Opened with the callee side secured under every suite, its keys numbered
/// from 1.
async fn callee_secured(bench: &Bench) -> (AnchorGrant, Vec<String>) {
    let replies = [granted(AT_CALLEE, SAVP, &lines(&ALL, 1)), granted(AT_CALLER, AVP, "")];
    open(bench, opening(&[], &ALL), replies).await
}

async fn stated(bench: &Bench, far: Far, reply: String) -> (Answer, Vec<String>) {
    let (port, far) = (bench.port.clone(), AnchorCommand::Far(far));
    let (answer, sent) = scripted(bench, async move { port.send(&far).await }, &[reply]).await;
    (answer.expect("an answered command").expect("an answer"), bodies(&sent))
}

async fn renewed(bench: &Bench, renew: Renew, replies: &[String]) -> (Vec<RelayKey>, Vec<String>) {
    let port = bench.port.clone();
    let (keys, sent) = scripted(bench, async move { port.renew(&renew).await }, replies).await;
    (keys.expect("an answered renewal").expect("new keys"), bodies(&sent))
}

fn of(keys: &[RelayKey], tag: u32) -> (u32, Arc<MasterKey>) {
    (tag, keys.iter().find(|key| key.tag == tag).expect("a key of that name").key.clone())
}

fn named(keys: &[RelayKey]) -> Vec<(u32, String)> {
    keys.iter().map(|granted| (granted.tag, params(&granted.key))).collect()
}

/// The keys of `suites` numbered from `first`, under the names 1 and on.
fn numbered(suites: &[SrtpSuite], first: u8) -> Vec<(u32, String)> {
    (1..)
        .zip(suites)
        .map(|(tag, suite)| (tag, params(&key(*suite, first + tag as u8 - 1))))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn the_rtpengine_port_says_it_secures() {
    assert!(Bench::new().await.port.secures_media());
}

#[tokio::test(start_paused = true)]
async fn an_opening_with_the_callee_secured_is_an_offer_to_it_and_an_answer_to_the_caller() {
    let bench = Bench::new().await;
    let (grant, sent) = callee_secured(&bench).await;
    let offer = request("offer", ("caller", None), OF_ALL, &nobody(AVP, "sendrecv"), SAVP);
    let answer =
        request("answer", ("caller", Some("callee")), OF_ALL, &nobody(SAVP, "sendrecv"), AVP);
    assert_eq!(sent, [offer, answer]);
    assert_eq!(grant.callee, at("198.51.100.7:41234"));
    assert_eq!(grant.caller, at("198.51.100.7:43210"));
    assert_eq!(named(&grant.keys.callee), numbered(&ALL, 1));
    assert!(grant.keys.caller.is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_opening_with_the_caller_secured_is_an_offer_to_each_side_of_its_own_suites() {
    let bench = Bench::new().await;
    let replies = [granted(AT_CALLEE, AVP, ""), granted(AT_CALLER, SAVP, &lines(&[SHA1], 1))];
    let (grant, sent) = open(&bench, opening(&[SHA1], &[]), replies).await;
    let to_callee = request("offer", ("caller", None), OF_SHA1, &nobody(SAVP, "sendrecv"), AVP);
    let to_caller =
        request("offer", ("callee", Some("caller")), OF_SHA1, &nobody(AVP, "sendrecv"), SAVP);
    assert_eq!(sent, [to_callee, to_caller]);
    assert_eq!(named(&grant.keys.caller), numbered(&[SHA1], 1));
    assert!(grant.keys.callee.is_empty());

    let bench = Bench::new().await;
    let replies =
        [granted(AT_CALLEE, SAVP, &lines(&[SHA1], 1)), granted(AT_CALLER, SAVP, &lines(&GCM, 2))];
    let (grant, sent) = open(&bench, opening(&GCM, &[SHA1]), replies).await;
    let to_callee = request("offer", ("caller", None), OF_SHA1, &nobody(SAVP, "sendrecv"), SAVP);
    let to_caller =
        request("offer", ("callee", Some("caller")), OF_GCM, &nobody(SAVP, "sendrecv"), SAVP);
    assert_eq!(sent, [to_callee, to_caller]);
    assert_eq!(named(&grant.keys.caller), numbered(&GCM, 2));
    assert_eq!(named(&grant.keys.callee), numbered(&[SHA1], 1));
}

#[tokio::test(start_paused = true)]
async fn each_side_is_stated_in_its_own_profile_and_a_secured_one_by_its_partys_key() {
    let bench = Bench::new().await;
    let (grant, _) = callee_secured(&bench).await;
    let all = granted(AT_CALLEE, SAVP, &lines(&ALL, 1));
    let (answer, sent) = stated(&bench, plain(AnchorSideId::Caller, CORE), all).await;
    let core = party(CORE, AVP, "", "sendrecv");
    assert_eq!(sent, [request("answer", ("callee", Some("caller")), OF_ALL, &core, SAVP)]);
    assert_eq!(answer, Answer::Taken);

    let far = keyed(AnchorSideId::Callee, P, SHA1, 9, of(&grant.keys.callee, 3));
    let far = Far { rtcp: Some(at("203.0.113.62:17001")), ..far };
    let (answer, sent) = stated(&bench, far, granted(AT_CALLER, AVP, "")).await;
    let lines = format!("a=rtcp:17001\r\n{}", line(3, SHA1, 9));
    let speaks = party(P, SAVP, &lines, "sendrecv");
    assert_eq!(sent, [request("answer", ("caller", Some("callee")), OF_ALL, &speaks, AVP)]);
    assert_eq!(answer, Answer::Taken);

    let kept = granted(AT_CALLEE, SAVP, &line(3, SHA1, 3));
    let (answer, _) = stated(&bench, plain(AnchorSideId::Caller, CORE), kept).await;
    assert_eq!(answer, Answer::Taken, "the one key left is the one in use");
}

#[tokio::test(start_paused = true)]
async fn a_side_closed_keeps_its_partys_address_and_key_and_one_never_stated_is_nobodys() {
    let bench = Bench::new().await;
    let (grant, _) = callee_secured(&bench).await;
    let plain_side = || granted(AT_CALLER, AVP, "");
    let (answer, sent) = stated(&bench, closed(AnchorSideId::Callee), plain_side()).await;
    let to_callee = |sdp: &str| request("answer", ("caller", Some("callee")), OF_ALL, sdp, AVP);
    assert_eq!((answer, sent), (Answer::Taken, vec![to_callee(&nobody(SAVP, "inactive"))]));

    let far = keyed(AnchorSideId::Callee, P, SHA1, 9, of(&grant.keys.callee, 3));
    stated(&bench, far, plain_side()).await;
    let (answer, sent) = stated(&bench, closed(AnchorSideId::Callee), plain_side()).await;
    let held = party(P, SAVP, &line(3, SHA1, 9), "inactive");
    assert_eq!((answer, sent), (Answer::Taken, vec![to_callee(&held)]));
}

#[tokio::test(start_paused = true)]
async fn a_learned_side_is_stated_so_and_held_to_its_address_once_closed() {
    let bench = Bench::new().await;
    let (grant, _) = callee_secured(&bench).await;
    let far = keyed(AnchorSideId::Callee, P, SHA1, 9, of(&grant.keys.callee, 3));
    let far = far.with_source(MediaSource::Learned);
    let (_, sent) = stated(&bench, far, granted(AT_CALLER, AVP, "")).await;
    assert!(sent[0].contains("17:endpoint-learning9:heuristic5:flags"), "{}", sent[0]);
    let (_, sent) = stated(&bench, closed(AnchorSideId::Callee), granted(AT_CALLER, AVP, "")).await;
    assert!(sent[0].contains("17:endpoint-learning3:off5:flags"), "{}", sent[0]);
}

#[tokio::test(start_paused = true)]
async fn a_renewal_empties_the_side_then_offers_it_plain_then_secured() {
    let bench = Bench::new().await;
    let (grant, _) = callee_secured(&bench).await;
    let all = granted(AT_CALLEE, SAVP, &lines(&ALL, 1));
    stated(&bench, plain(AnchorSideId::Caller, CORE), all).await;
    let old = of(&grant.keys.callee, 3);
    let far = keyed(AnchorSideId::Callee, P, SHA1, 9, old.clone());
    stated(&bench, far, granted(AT_CALLER, AVP, "")).await;

    let replies = [
        granted(AT_CALLER, AVP, ""),
        granted(AT_CALLEE, AVP, ""),
        granted(AT_CALLEE, SAVP, &lines(&ALL, 11)),
    ];
    let (keys, sent) = renewed(&bench, renewal(AnchorSideId::Callee, &ALL), &replies).await;
    let (to_callee, core) = (("caller", Some("callee")), nobody(AVP, "inactive"));
    let expected = [
        request("answer", to_callee, OF_ALL, &nobody(SAVP, "inactive"), AVP),
        request("offer", to_callee, OF_ALL, &core, AVP),
        request("offer", to_callee, OF_ALL, &core, SAVP),
    ];
    assert_eq!(sent, expected);
    assert_eq!(named(&keys), numbered(&ALL, 11));

    let far = keyed(AnchorSideId::Callee, NEXT, SHA1, 9, old);
    let answer = bench.port.send(&AnchorCommand::Far(far)).await.expect("an answer, unsent");
    assert!(matches!(answer, Answer::Refused(_)), "a key it had before: {answer:?}");
    assert!(bench.drained().is_empty());
    let far = keyed(AnchorSideId::Callee, NEXT, SHA1, 10, of(&keys, 3));
    let (answer, sent) = stated(&bench, far, granted(AT_CALLER, AVP, "")).await;
    let speaks = party(NEXT, SAVP, &line(3, SHA1, 10), "sendrecv");
    assert_eq!(sent, [request("answer", to_callee, OF_ALL, &speaks, AVP)]);
    assert_eq!(answer, Answer::Taken);
}

/// The other party is secured and stated: it stays at its address, and no key
/// of its own is named, or the relay would speak under it.
#[tokio::test(start_paused = true)]
async fn a_renewal_beside_a_secured_party_states_its_address_and_no_key() {
    let bench = Bench::new().await;
    let replies =
        [granted(AT_CALLEE, SAVP, &lines(&ALL, 1)), granted(AT_CALLER, SAVP, &lines(&ALL, 4))];
    let (grant, _) = open(&bench, opening(&ALL, &ALL), replies).await;
    let far = keyed(AnchorSideId::Caller, CORE, SHA1, 8, of(&grant.keys.caller, 3));
    let far = Far { rtcp: Some(at("203.0.113.61:16001")), ..far };
    let all = granted(AT_CALLEE, SAVP, &lines(&ALL, 1));
    assert_eq!(stated(&bench, far, all).await.0, Answer::Taken);
    let replies = [
        granted(AT_CALLER, SAVP, &line(3, SHA1, 6)),
        granted(AT_CALLEE, AVP, ""),
        granted(AT_CALLEE, SAVP, &lines(&ALL, 11)),
    ];
    let (_, sent) = renewed(&bench, renewal(AnchorSideId::Callee, &ALL), &replies).await;
    let keyless = party(CORE, SAVP, "a=rtcp:16001\r\n", "inactive");
    let to_callee = ("caller", Some("callee"));
    let expected = [
        request("answer", to_callee, OF_ALL, &nobody(SAVP, "inactive"), SAVP),
        request("offer", to_callee, OF_ALL, &keyless, AVP),
        request("offer", to_callee, OF_ALL, &keyless, SAVP),
    ];
    assert_eq!(sent, expected);
}

#[tokio::test(start_paused = true)]
async fn a_side_secured_by_a_renewal_or_made_plain_by_one_is_stated_so() {
    let bench = Bench::new().await;
    let replies = [granted(AT_CALLEE, AVP, ""), granted(AT_CALLER, AVP, "")];
    let (_, sent) = open(&bench, opening(&[], &[]), replies).await;
    assert!(sent.iter().all(|request| !request.contains("DTLS")), "a plain opening: {sent:?}");
    let replies = [
        granted(AT_CALLER, AVP, ""),
        granted(AT_CALLEE, AVP, ""),
        granted(AT_CALLEE, SAVP, &lines(&ALL, 1)),
    ];
    let (keys, sent) = renewed(&bench, renewal(AnchorSideId::Callee, &ALL), &replies).await;
    let (to_callee, core) = (("caller", Some("callee")), nobody(AVP, "inactive"));
    let expected = [
        request("answer", to_callee, OF_ALL, &core, AVP),
        request("offer", to_callee, OF_ALL, &core, AVP),
        request("offer", to_callee, OF_ALL, &core, SAVP),
    ];
    assert_eq!(sent, expected);
    let far = keyed(AnchorSideId::Callee, P, SHA1, 9, of(&keys, 3));
    assert_eq!(stated(&bench, far, granted(AT_CALLER, AVP, "")).await.0, Answer::Taken);

    let replies = [granted(AT_CALLER, AVP, ""), granted(AT_CALLEE, AVP, "")];
    let (keys, sent) = renewed(&bench, renewal(AnchorSideId::Callee, &[]), &replies).await;
    let expected = [
        request("answer", to_callee, OF_ALL, &nobody(SAVP, "inactive"), AVP),
        request("offer", to_callee, OF_ALL, &core, AVP),
    ];
    assert_eq!((keys.len(), sent), (0, expected.to_vec()));
    let far = plain(AnchorSideId::Callee, NEXT);
    assert_eq!(stated(&bench, far, granted(AT_CALLER, AVP, "")).await.0, Answer::Taken);
}

#[tokio::test(start_paused = true)]
async fn an_opening_repeated_answers_the_grant_it_gave_while_the_relay_holds_the_session() {
    let bench = Bench::new().await;
    let (grant, _) = callee_secured(&bench).await;
    let port = bench.port.clone();
    let again = async move { port.open(&opening(&[], &ALL)).await };
    let held = "d6:result2:ok4:tagsdee".to_owned();
    let (answer, sent) = scripted(&bench, again, &[held]).await;
    assert_eq!(bodies(&sent), ["d7:call-id9:example-17:command5:querye"]);
    assert_eq!(answer, Some(Ok(grant)));
    assert_eq!(bench.port.counters().granted, 1);
}

#[tokio::test(start_paused = true)]
async fn a_session_released_is_known_no_more_and_its_sides_are_not_held() {
    let bench = Bench::new().await;
    let (grant, _) = callee_secured(&bench).await;
    let port = bench.port.clone();
    let release = AnchorCommand::Release(Release::new(SESSION));
    let released = async move { port.send(&release).await };
    scripted(&bench, released, &[RELEASED.to_owned()]).await;
    let far = keyed(AnchorSideId::Callee, P, SHA1, 9, of(&grant.keys.callee, 3));
    let answer = bench.port.send(&AnchorCommand::Far(far)).await;
    assert_eq!(answer, Ok(Answer::NotHeld));
    assert!(bench.drained().is_empty(), "no key is sent of a session not held");
    let (answer, _) = stated(&bench, plain(AnchorSideId::Caller, CORE), UNKNOWN.to_owned()).await;
    assert_eq!(answer, Answer::NotHeld);
}

/// A plain session is commanded in the bytes of a relay that secures nothing.
#[tokio::test(start_paused = true)]
async fn a_session_with_no_secured_side_names_no_profile_and_no_suite() {
    let bench = Bench::new().await;
    let replies = [granted(AT_CALLEE, AVP, ""), granted(AT_CALLER, AVP, "")];
    let (_, mut sent) = open(&bench, opening(&[], &[]), replies).await;
    let held = Far { direction: Direction::Inactive, ..plain(AnchorSideId::Callee, P) };
    for far in [plain(AnchorSideId::Caller, CORE), held] {
        sent.extend(stated(&bench, far, OK.to_owned()).await.1);
    }
    for request in &sent {
        let secures = ["DTLS", "recrypt", "SDES", "transport protocol", "SAVP"];
        assert!(secures.iter().all(|word| !request.contains(word)), "{request}");
    }
    assert_eq!(sent.len(), 4);
}
