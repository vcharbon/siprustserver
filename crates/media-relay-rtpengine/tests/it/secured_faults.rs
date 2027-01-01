//! What the port makes of a relay that keys a secured side otherwise than
//! asked, refuses, says nothing, or answers late; of a command it may not
//! send; and that no key shows in what it answers, logs or prints.

use std::sync::Arc;
use std::time::Duration;

use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, Far, FarSecurity,
    Open, RelayKey, Release, Renew, SrtpSuite, Unreachable,
};
use media_relay_rtpengine::Settings;
use srtp::MasterKey;

use crate::keyed::{
    bodies, closed, granted, key, keyed, line, lines, opening, params, plain, renewal, scripted,
    SESSION,
};
use crate::relay::{at, s, Bench, Received, BIND, CONTROL, MEDIA, UNKNOWN};

const ALL: [SrtpSuite; 3] = SrtpSuite::ALL;
const GCM_256: SrtpSuite = SrtpSuite::AeadAes256Gcm;
const SHA1: SrtpSuite = SrtpSuite::AesCm128HmacSha1_80;
const AVP: &str = "RTP/AVP";
const SAVP: &str = "RTP/SAVP";
const AT_CALLER: u16 = 43210;
const AT_CALLEE: u16 = 41234;
const CORE: &str = "203.0.113.61:16000";
const P: &str = "203.0.113.62:17000";
const RELEASED: &str = "d4:tagsde6:result2:oke";

type Opened = Option<Result<AnchorGrant, AnchorRefused>>;
type Renewed = Option<Result<Vec<RelayKey>, AnchorRefused>>;
type Sent = Option<Result<Answer, Unreachable>>;

async fn open(bench: &Bench, open: Open, replies: &[String]) -> (Opened, Vec<Received>) {
    let port = bench.port.clone();
    scripted(bench, async move { port.open(&open).await }, replies).await
}

async fn renew(bench: &Bench, renew: Renew, replies: &[String]) -> (Renewed, Vec<Received>) {
    let port = bench.port.clone();
    scripted(bench, async move { port.renew(&renew).await }, replies).await
}

async fn state(bench: &Bench, far: Far, replies: &[String]) -> (Sent, Vec<Received>) {
    let (port, far) = (bench.port.clone(), AnchorCommand::Far(far));
    scripted(bench, async move { port.send(&far).await }, replies).await
}

/// A bench whose session has its callee side secured, and its key of SHA1-80.
async fn callee_secured() -> (Bench, (u32, Arc<MasterKey>)) {
    let bench = Bench::new().await;
    let replies = [granted(AT_CALLEE, SAVP, &lines(&ALL, 1)), granted(AT_CALLER, AVP, "")];
    let (grant, _) = open(&bench, opening(&[], &ALL), &replies).await;
    let keys = grant.expect("answered").expect("a grant").keys.callee;
    (bench, (3, keys.get(2).expect("a key a suite").key.clone()))
}

fn refusal(reason: &str) -> String {
    format!("d12:error-reason{}6:result5:errore", s(reason))
}

/// The ways a description of a side asked under every suite may key it
/// otherwise; `first` numbers its keys.
fn miskeyed(port: u16, first: u8) -> Vec<(&'static str, String)> {
    let all = lines(&ALL, first);
    let secured = |lines: &str| granted(port, SAVP, lines);
    let sha1 = line(3, SHA1, first + 2);
    let unencrypted = sha1.replace("\r\n", " UNENCRYPTED_SRTP\r\n");
    let others = || all.replace(&sha1, "");
    vec![
        ("no key", secured("")),
        ("a suite short", secured(&lines(&ALL[..2], first))),
        ("another order", secured(&(sha1.clone() + &others()))),
        ("one name twice", secured(&(others() + &line(2, SHA1, first + 2)))),
        ("a suite more", secured(&(all.clone() + &line(4, GCM_256, 40)))),
        ("no encryption", secured(&(others() + &unencrypted))),
        (
            "no key's text",
            secured(&(others() + "a=crypto:3 AES_CM_128_HMAC_SHA1_80 inline:AA\r\n")),
        ),
        ("DTLS beside", secured(&(all.clone() + "a=fingerprint:sha-256 AA:BB\r\n"))),
        ("the clear", granted(port, AVP, "")),
        ("keys in the clear", granted(port, AVP, &all)),
        ("feedback", granted(port, "RTP/SAVPF", &all)),
    ]
}

#[tokio::test(start_paused = true)]
async fn an_opening_keyed_otherwise_than_asked_is_refused() {
    for (what, reply) in miskeyed(AT_CALLEE, 1) {
        let bench = Bench::new().await;
        let (answer, sent) = open(&bench, opening(&[], &ALL), &[reply]).await;
        assert!(matches!(answer, Some(Err(_))), "{what}: {answer:?}");
        assert_eq!((sent.len(), bench.port.counters().granted), (1, 0), "{what}");
    }
    let bench = Bench::new().await;
    let callee = granted(AT_CALLEE, SAVP, &lines(&ALL, 1));
    let same = [callee.clone(), granted(AT_CALLER, SAVP, &lines(&ALL, 1))];
    let (answer, _) = open(&bench, opening(&ALL, &ALL), &same).await;
    assert!(matches!(answer, Some(Err(_))), "one key on both sides: {answer:?}");
    let secured = [callee, granted(AT_CALLER, SAVP, &lines(&ALL, 4))];
    let (answer, _) = open(&bench, opening(&[], &ALL), &secured).await;
    assert!(matches!(answer, Some(Err(_))), "a plain side secured: {answer:?}");
    assert_eq!(bench.port.counters().granted, 0);
}

/// Released while its first request is under way, an opening with a secured
/// caller side sends no second, which would make the session again; opened
/// anew under the name, it does.
#[tokio::test(start_paused = true)]
async fn an_opening_released_under_way_sends_no_second_request() {
    let bench = Bench::new().await;
    let port = bench.port.clone();
    let asked = tokio::spawn(async move { port.open(&opening(&ALL, &[])).await });
    let offer = bench.next().await;
    let (port, release) = (bench.port.clone(), AnchorCommand::Release(Release::new(SESSION)));
    let released = async move { port.send(&release).await };
    let (answer, _) = scripted(&bench, released, &[RELEASED.to_owned()]).await;
    assert!(matches!(answer, Some(Ok(Answer::Released(_)))), "{answer:?}");
    bench.reply(&offer, &granted(AT_CALLEE, AVP, "")).await;
    let refused = Err(AnchorRefused("the session was released".to_owned()));
    let answer = tokio::time::timeout(Duration::from_secs(5), asked).await;
    assert_eq!(answer.expect("no second request is awaited").unwrap(), refused);
    let sent = bench.drained();
    assert!(sent.iter().all(|request| request.cookie() == offer.cookie()), "none after it");
    let replies = [granted(AT_CALLEE, AVP, ""), granted(AT_CALLER, SAVP, &lines(&ALL, 1))];
    let (grant, _) = open(&bench, opening(&ALL, &[]), &replies).await;
    assert!(matches!(grant, Some(Ok(_))), "{grant:?}");
}

#[tokio::test(start_paused = true)]
async fn a_secured_opening_lost_or_unread_stays_pending_and_one_answered_late_is_granted() {
    let bench = Bench::new().await;
    let (answer, sent) = open(&bench, opening(&[], &ALL), &[]).await;
    assert_eq!(answer, None);
    assert!(sent.len() > 1 && sent.iter().all(|again| again.raw == sent[0].raw));
    for unread in ["d6:result2:oke", "d6:result4:ponge", "d3:sdp3:x=y6:result2:oke"] {
        let (answer, _) = open(&bench, opening(&[], &ALL), &[unread.to_owned()]).await;
        assert_eq!(answer, None, "{unread}");
    }
    let port = bench.port.clone();
    let late = tokio::spawn(async move { port.open(&opening(&[], &ALL)).await });
    let offer = bench.next().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    bench.drained();
    bench.reply(&offer, &granted(AT_CALLEE, SAVP, &lines(&ALL, 1))).await;
    let answer = bench.next().await;
    bench.reply(&answer, &granted(AT_CALLER, AVP, "")).await;
    let grant = late.await.unwrap().expect("a late grant");
    assert_eq!(grant.keys.callee.len(), 3);
}

/// What the relay speaks under toward the other side shows in the reply of
/// each statement: where it is not what the side was granted, the session
/// goes, and the call with it.
#[tokio::test(start_paused = true)]
async fn a_statement_that_leaves_the_other_side_keyed_otherwise_lets_the_session_go() {
    let mut cases = miskeyed(AT_CALLEE, 1);
    cases.push(("keys never granted", granted(AT_CALLEE, SAVP, &lines(&ALL, 11))));
    cases.push(("one of the keys offered", granted(AT_CALLEE, SAVP, &line(3, SHA1, 3))));
    cases.push(("another port", granted(AT_CALLEE + 2, SAVP, &lines(&ALL, 1))));
    for (what, reply) in cases {
        let (bench, _) = callee_secured().await;
        let replies = [reply, RELEASED.to_owned()];
        let (answer, sent) = state(&bench, plain(AnchorSideId::Caller, CORE), &replies).await;
        assert_eq!(answer, Some(Ok(Answer::NotHeld)), "{what}");
        let commands: Vec<String> = sent.iter().map(Received::command).collect();
        assert_eq!(commands, ["answer", "delete"], "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_party_spoken_to_is_spoken_to_under_the_one_key_it_was_told() {
    for (what, lines) in [
        ("another key of its own", line(1, GCM_256, 1)),
        ("a key never granted", line(3, SHA1, 11)),
        ("its key under another name", line(1, SHA1, 3)),
        ("no key", String::new()),
    ] {
        let (bench, ours) = callee_secured().await;
        let far = keyed(AnchorSideId::Callee, P, SHA1, 9, ours);
        let (answer, _) = state(&bench, far, &[granted(AT_CALLER, AVP, "")]).await;
        assert_eq!(answer, Some(Ok(Answer::Taken)));
        let replies = [granted(AT_CALLEE, SAVP, &lines), RELEASED.to_owned()];
        let (answer, _) = state(&bench, plain(AnchorSideId::Caller, CORE), &replies).await;
        assert_eq!(answer, Some(Ok(Answer::NotHeld)), "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_secured_statement_refused_lost_or_unread_is_answered_so() {
    let (bench, ours) = callee_secured().await;
    let far = || keyed(AnchorSideId::Callee, P, SHA1, 9, ours.clone());
    let (answer, sent) = state(&bench, far(), &[]).await;
    assert!(matches!(answer, Some(Err(_))), "{answer:?}");
    let (answer, again) = state(&bench, far(), &["d6:result4:ponge".to_owned()]).await;
    assert!(matches!(answer, Some(Err(_))), "{answer:?}");
    assert_eq!(again[0].raw, sent[0].raw, "a retry goes under its cookie");
    let (answer, _) = state(&bench, far(), &[refusal("Ran out of ports")]).await;
    assert_eq!(answer, Some(Ok(Answer::Refused("Ran out of ports".to_owned()))));
    let (answer, _) = state(&bench, far(), &["d6:result2:oke".to_owned()]).await;
    assert!(matches!(answer, Some(Err(_))), "a side not described is not checked: {answer:?}");
    let (answer, _) = state(&bench, far(), &[UNKNOWN.to_owned()]).await;
    assert_eq!(answer, Some(Ok(Answer::NotHeld)));
}

#[tokio::test(start_paused = true)]
async fn a_statement_the_session_was_not_keyed_for_is_refused_unsent() {
    let (bench, ours) = callee_secured().await;
    let callee = AnchorSideId::Callee;
    let far = |ours| keyed(callee, P, SHA1, 9, ours);
    let mut keyless = far(ours.clone());
    if let FarSecurity::Secured(Some(keys)) = &mut keyless.security {
        keys.party.key = None;
    }
    let other_suite = keyed(callee, P, GCM_256, 9, ours.clone());
    for (what, far) in [
        ("a key the shell held no more", keyless),
        ("a name of another key", far((1, ours.1.clone()))),
        ("a key never granted", far((3, key(SHA1, 30)))),
        ("another suite", other_suite),
        ("the clear", plain(callee, P)),
        ("a plain side secured", keyed(AnchorSideId::Caller, CORE, SHA1, 9, ours.clone())),
        ("a plain side closed as a secured one", closed(AnchorSideId::Caller)),
    ] {
        let (answer, sent) = state(&bench, far, &[]).await;
        assert!(matches!(answer, Some(Ok(Answer::Refused(_)))), "{what}: {answer:?}");
        assert!(sent.is_empty(), "{what}");
    }
}

/// The relay draws a key nobody was told of for a party stated under a second
/// of the keys it was offered.
#[tokio::test(start_paused = true)]
async fn a_party_stated_under_one_key_is_stated_under_no_other_until_a_renewal() {
    let bench = Bench::new().await;
    let replies = [granted(AT_CALLEE, SAVP, &lines(&ALL, 1)), granted(AT_CALLER, AVP, "")];
    let (grant, _) = open(&bench, opening(&[], &ALL), &replies).await;
    let keys = grant.expect("answered").expect("a grant").keys.callee;
    let far = |suite, tag: u32| {
        let ours = keys.iter().find(|key| key.tag == tag).expect("a key of that name");
        keyed(AnchorSideId::Callee, P, suite, 9, (tag, ours.key.clone()))
    };
    let taken = [granted(AT_CALLER, AVP, "")];
    assert_eq!(state(&bench, far(SHA1, 3), &taken).await.0, Some(Ok(Answer::Taken)));
    let (answer, sent) = state(&bench, far(GCM_256, 1), &[]).await;
    assert!(matches!(answer, Some(Ok(Answer::Refused(_)))), "{answer:?}");
    assert!(sent.is_empty());
    assert_eq!(state(&bench, far(SHA1, 3), &taken).await.0, Some(Ok(Answer::Taken)));
}

/// Whether the relay took a statement it did not answer is not known: what it
/// says next of that side is held to either.
#[tokio::test(start_paused = true)]
async fn after_a_statement_lost_the_side_is_keyed_as_before_it_or_as_it_asked() {
    for lines in [lines(&ALL, 1), line(3, SHA1, 3)] {
        let (bench, ours) = callee_secured().await;
        let (lost, _) = state(&bench, keyed(AnchorSideId::Callee, P, SHA1, 9, ours), &[]).await;
        assert!(matches!(lost, Some(Err(_))), "{lost:?}");
        let reply = [granted(AT_CALLEE, SAVP, &lines)];
        let (answer, _) = state(&bench, plain(AnchorSideId::Caller, CORE), &reply).await;
        assert_eq!(answer, Some(Ok(Answer::Taken)), "{lines}");
    }
}

/// The replies of a renewal of the callee side, its last `last`.
fn renewing(last: String) -> [String; 3] {
    [granted(AT_CALLER, AVP, ""), granted(AT_CALLEE, AVP, ""), last]
}

#[tokio::test(start_paused = true)]
async fn a_renewal_keyed_otherwise_than_asked_is_refused_and_leaves_the_session_unstated() {
    let callee = AnchorSideId::Callee;
    let mut cases = miskeyed(AT_CALLEE, 11);
    cases.push(("the keys it had", granted(AT_CALLEE, SAVP, &lines(&ALL, 1))));
    cases.push(("another port", granted(AT_CALLEE + 2, SAVP, &lines(&ALL, 11))));
    for (what, last) in cases {
        let (bench, ours) = callee_secured().await;
        let (answer, _) = renew(&bench, renewal(callee, &ALL), &renewing(last)).await;
        assert!(matches!(answer, Some(Err(_))), "{what}: {answer:?}");
        for far in [plain(AnchorSideId::Caller, CORE), keyed(callee, P, SHA1, 9, ours)] {
            let (answer, sent) = state(&bench, far, &[]).await;
            assert!(matches!(answer, Some(Ok(Answer::Refused(_)))), "{what}: {answer:?}");
            assert!(sent.is_empty(), "{what}");
        }
        let replies = renewing(granted(AT_CALLEE, SAVP, &lines(&ALL, 21)));
        let (answer, _) = renew(&bench, renewal(callee, &ALL), &replies).await;
        let ours = (3, answer.unwrap().expect("a second renewal")[2].key.clone());
        let far = keyed(callee, P, SHA1, 9, ours);
        let (answer, _) = state(&bench, far, &[granted(AT_CALLER, AVP, "")]).await;
        assert_eq!(answer, Some(Ok(Answer::Taken)), "{what}");
    }
}

/// An offer creates a session the relay does not hold: none is sent of one.
#[tokio::test(start_paused = true)]
async fn a_renewal_of_a_session_gone_offers_nothing() {
    let callee = AnchorSideId::Callee;
    let (bench, _) = callee_secured().await;
    let (answer, sent) = renew(&bench, renewal(callee, &ALL), &[UNKNOWN.to_owned()]).await;
    assert!(matches!(answer, Some(Err(_))), "{answer:?}");
    assert_eq!(sent.iter().map(Received::command).collect::<Vec<_>>(), ["answer"]);

    let (bench, _) = callee_secured().await;
    let port = bench.port.clone();
    let waiting = tokio::spawn(async move { port.renew(&renewal(callee, &ALL)).await });
    let first = bench.next().await;
    let (port, release) = (bench.port.clone(), Release::new(SESSION));
    let released = tokio::spawn(async move { port.send(&AnchorCommand::Release(release)).await });
    let mut delete = bench.next().await;
    while delete.command() != "delete" {
        delete = bench.next().await;
    }
    bench.reply(&delete, RELEASED).await;
    assert!(matches!(released.await.unwrap(), Ok(Answer::Released(_))));
    bench.drained();
    bench.reply(&first, &granted(AT_CALLER, AVP, "")).await;
    let answer = tokio::time::timeout(Duration::from_secs(5), waiting).await;
    assert!(matches!(answer, Ok(Ok(Err(_)))), "{answer:?}");
    assert!(bench.drained().is_empty());

    let bench = Bench::new().await;
    let (answer, sent) = renew(&bench, renewal(callee, &ALL), &[]).await;
    assert!(matches!(answer, Some(Err(_))), "a session never opened: {answer:?}");
    assert!(sent.is_empty());
}

/// An offer the relay took after it let the session go has made it again.
#[tokio::test(start_paused = true)]
async fn a_session_released_under_a_renewals_offer_is_deleted_again() {
    let (bench, _) = callee_secured().await;
    let port = bench.port.clone();
    let waiting =
        tokio::spawn(async move { port.renew(&renewal(AnchorSideId::Callee, &ALL)).await });
    let first = bench.next().await;
    bench.reply(&first, &granted(AT_CALLER, AVP, "")).await;
    let offer = bench.next().await;
    let (port, release) = (bench.port.clone(), Release::new(SESSION));
    let released = tokio::spawn(async move { port.send(&AnchorCommand::Release(release)).await });
    let mut delete = bench.next().await;
    while delete.command() != "delete" {
        delete = bench.next().await;
    }
    bench.reply(&delete, RELEASED).await;
    assert!(matches!(released.await.unwrap(), Ok(Answer::Released(_))));
    bench.drained();
    bench.reply(&offer, &granted(AT_CALLEE, AVP, "")).await;
    let again = bench.next().await;
    assert_eq!(again.command(), "delete");
    bench.reply(&again, RELEASED).await;
    let answer = tokio::time::timeout(Duration::from_secs(5), waiting).await;
    assert!(matches!(answer, Ok(Ok(Err(_)))), "{answer:?}");
}

#[tokio::test(start_paused = true)]
async fn a_renewal_lost_stays_pending_and_no_side_is_stated_until_it_ends() {
    let (bench, _) = callee_secured().await;
    let port = bench.port.clone();
    let renewing =
        tokio::spawn(async move { port.renew(&renewal(AnchorSideId::Callee, &ALL)).await });
    let first = bench.next().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!renewing.is_finished());
    bench.drained();
    let (answer, sent) = state(&bench, plain(AnchorSideId::Caller, CORE), &[]).await;
    assert!(matches!(answer, Some(Ok(Answer::Refused(_)))), "{answer:?}");
    assert!(sent.is_empty());
    bench.reply(&first, &granted(AT_CALLER, AVP, "")).await;
    for reply in [granted(AT_CALLEE, AVP, ""), granted(AT_CALLEE, SAVP, &lines(&ALL, 11))] {
        let offer = bench.next().await;
        bench.reply(&offer, &reply).await;
    }
    assert_eq!(renewing.await.unwrap().expect("a late renewal").len(), 3);
    let all = granted(AT_CALLEE, SAVP, &lines(&ALL, 11));
    let (answer, _) = state(&bench, plain(AnchorSideId::Caller, CORE), &[all]).await;
    assert_eq!(answer, Some(Ok(Answer::Taken)));
}

/// A secured session forgotten would have its plain side stated as one of a
/// call that secures nothing.
#[tokio::test(start_paused = true)]
async fn at_the_bound_a_plain_session_is_forgotten_and_a_secured_one_never() {
    let mut settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    settings.granted_max = 1;
    let bench = Bench::with(settings).await;
    let named = |name: &str, open: Open| Open { session: name.to_owned(), ..open };
    let both_plain = [granted(AT_CALLEE, AVP, ""), granted(AT_CALLER, AVP, "")];
    let (answer, _) = open(&bench, named("example-0", opening(&[], &[])), &both_plain).await;
    assert!(matches!(answer, Some(Ok(_))), "{answer:?}");
    let secured = [granted(AT_CALLEE, SAVP, &lines(&ALL, 1)), granted(AT_CALLER, AVP, "")];
    let (answer, _) = open(&bench, opening(&[], &ALL), &secured).await;
    assert!(matches!(answer, Some(Ok(_))), "{answer:?}");
    let (answer, sent) = open(&bench, named("example-2", opening(&[], &ALL)), &[]).await;
    assert!(matches!(answer, Some(Err(_))), "{answer:?}");
    assert!(sent.is_empty());
    let (answer, _) = open(&bench, named("example-3", opening(&[], &[])), &both_plain).await;
    assert!(matches!(answer, Some(Ok(_))), "{answer:?}");
    let all = granted(AT_CALLEE, SAVP, &lines(&ALL, 1));
    let (answer, sent) = state(&bench, plain(AnchorSideId::Caller, CORE), &[all]).await;
    assert_eq!(answer, Some(Ok(Answer::Taken)));
    assert!(bodies(&sent)[0].contains("RTP/SAVP"), "the secured session is remembered");
    let port = bench.port.clone();
    let release = AnchorCommand::Release(Release::new(SESSION));
    let (answer, _) =
        scripted(&bench, async move { port.send(&release).await }, &[RELEASED.to_owned()]).await;
    assert!(matches!(answer, Some(Ok(Answer::Released(_)))));
    let (answer, _) = open(&bench, named("example-2", opening(&[], &ALL)), &secured).await;
    assert!(matches!(answer, Some(Ok(_))), "{answer:?}");
}

/// `key` as it may be written: its key parameters' base64, that without
/// padding, the octets in hex and as a `Debug` lists them.
fn written(key: &MasterKey) -> Vec<String> {
    let base64 = params(key).trim_start_matches("inline:").to_owned();
    let n = key.suite().key_len() as u8;
    let first = key_octets(&base64);
    let hex: String = first.iter().take(n.into()).map(|octet| format!("{octet:02x}")).collect();
    let listed: Vec<String> = first.iter().take(8).map(u8::to_string).collect();
    vec![base64.trim_end_matches('=').to_owned(), hex, listed.join(", ")]
}

fn key_octets(base64: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bits = base64.bytes().filter_map(|c| ALPHABET.iter().position(|known| *known == c));
    let bits: Vec<u8> =
        bits.flat_map(|six| (0..6).rev().map(move |at| (six >> at & 1) as u8)).collect();
    let (octets, _) = bits.as_chunks::<8>();
    octets.iter().map(|octet| octet.iter().fold(0, |all, bit| all << 1 | bit)).collect()
}

/// A relay that quotes what it was sent, and one that states a result of its
/// own, are as wordy as a relay can be.
#[tokio::test(start_paused = true)]
async fn no_key_shows_in_an_answer_an_error_a_print_or_the_log() {
    let (_guard, log) = observe_testkit::test_buffer();
    let (bench, ours) = callee_secured().await;
    let callee = AnchorSideId::Callee;
    let quoting = |n| refusal(&format!("Failed to parse {}", line(3, SHA1, n)));
    let odd = |n| {
        let result = format!("no {}", line(3, SHA1, n));
        format!("d6:result{}e", s(&result))
    };
    let mut shown = Vec::new();
    for reply in [quoting(9), odd(9)] {
        let far = keyed(callee, P, SHA1, 9, ours.clone());
        shown.push(format!("{far:?}"));
        shown.push(format!("{:?}", state(&bench, far, &[reply]).await.0));
    }
    let taken = [granted(AT_CALLER, AVP, "")];
    let far = keyed(callee, P, SHA1, 9, ours.clone());
    shown.push(format!("{:?}", state(&bench, far, &taken).await.0));
    let other = [granted(AT_CALLEE, SAVP, &lines(&ALL, 11)), RELEASED.to_owned()];
    shown.push(format!("{:?}", state(&bench, plain(AnchorSideId::Caller, CORE), &other).await.0));
    for reply in [quoting(1), granted(AT_CALLEE, SAVP, &lines(&ALL[..2], 1))] {
        shown.push(format!("{:?}", open(&bench, opening(&[], &ALL), &[reply]).await.0));
    }
    let replies = [granted(AT_CALLEE, SAVP, &lines(&ALL, 1)), granted(AT_CALLER, AVP, "")];
    shown.push(format!("{:?}", open(&bench, opening(&[], &ALL), &replies).await.0));
    let (answer, _) = renew(&bench, renewal(callee, &ALL), &renewing(quoting(12))).await;
    shown.push(format!("{answer:?}"));
    shown.push(format!("{:?}", bench.port.counters()));
    shown.extend(log.lines());
    shown.extend(log.spans().iter().map(|span| span.line()));
    for number in (1..=3).chain([9, 11, 12, 13]) {
        for suite in ALL {
            for form in written(&key(suite, number)) {
                let holds = shown.iter().find(|text| text.contains(&form));
                assert!(holds.is_none(), "{holds:?} holds the key {number} of {}", suite.name());
            }
        }
    }
    let quoted = shown.iter().filter(|text| text.contains("Failed to parse")).count();
    assert_eq!(quoted, 3, "the reasons are still told: {shown:?}");
    assert_eq!(bodies(&bench.drained()), Vec::<String>::new());
}

/// The queue gave up the release of a secured session it never sent: the
/// session goes at the bound as one released, and no other secured one does.
#[tokio::test(start_paused = true)]
async fn a_secured_session_whose_release_is_given_up_makes_room_for_another() {
    let mut settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    settings.granted_max = 1;
    let bench = Bench::with(settings).await;
    let named = |name: &str| Open { session: name.to_owned(), ..opening(&[], &ALL) };
    let secured = [granted(AT_CALLEE, SAVP, &lines(&ALL, 1)), granted(AT_CALLER, AVP, "")];
    let (answer, _) = open(&bench, named("example-1"), &secured).await;
    assert!(matches!(answer, Some(Ok(_))), "{answer:?}");
    bench.port.release_given_up("example-0");
    let (answer, _) = open(&bench, named("example-2"), &[]).await;
    assert!(matches!(answer, Some(Err(_))), "{answer:?}");
    bench.port.release_given_up("example-1");
    let (answer, _) = open(&bench, named("example-2"), &secured).await;
    assert!(matches!(answer, Some(Ok(_))), "{answer:?}");
    let (answer, _) = open(&bench, named("example-3"), &[]).await;
    assert!(matches!(answer, Some(Err(_))), "{answer:?}");
}

/// Two openings at once with one place left: the second is refused before the
/// relay hears of it, never granted and not remembered. A place goes back
/// when its opening is refused, or given up by who asked it.
#[tokio::test(start_paused = true)]
async fn an_opening_holds_its_place_at_the_bound_until_it_ends() {
    let mut settings = Settings::new("pair-1", at(CONTROL), at(BIND), "node-a", "main", MEDIA);
    settings.granted_max = 1;
    let bench = Bench::with(settings).await;
    let named = |name: &str| Open { session: name.to_owned(), ..opening(&[], &ALL) };
    let asked = |name: &str| {
        let (port, open) = (bench.port.clone(), named(name));
        tokio::spawn(async move { port.open(&open).await })
    };
    for given_up in [true, false] {
        let first = asked("example-1");
        let offer = bench.next().await;
        let (answer, sent) = open(&bench, named("example-2"), &[]).await;
        assert!(matches!(answer, Some(Err(_))), "{answer:?}, {} sent", sent.len());
        assert!(sent.is_empty());
        if given_up {
            first.abort();
        } else {
            bench.reply(&offer, &refusal("no")).await;
        }
        let ended = first.await;
        assert!(!matches!(ended, Ok(Ok(_))), "{ended:?}");
    }
    let secured = [granted(AT_CALLEE, SAVP, &lines(&ALL, 1)), granted(AT_CALLER, AVP, "")];
    let (answer, _) = open(&bench, named("example-2"), &secured).await;
    assert!(matches!(answer, Some(Ok(_))), "{answer:?}");
    assert_eq!(bench.port.counters().secured_held, 1);
}
