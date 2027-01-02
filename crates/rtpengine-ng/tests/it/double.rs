//! The double of the relay (`testkit`), on the cases it and the relay answer
//! alike: what each reply says, written out as the relay was seen to say it.

use std::time::Duration;

use rtpengine_ng::frame;
use rtpengine_ng::testkit::{cases, Relay, Said};

const SESSION: &str = "example-1";

/// What `said` comes to in a word or two.
fn told(said: &Said) -> String {
    let Said { result, reason, warning, side, webrtc, lists, counts } = said;
    let side = side.as_ref().map(|(profile, keys)| {
        format!("{} {}", profile.map_or("?", |profile| profile.name()), keys.len())
    });
    let webrtc = webrtc.map(|setup| setup.token().to_owned());
    let lists = lists.map(|held| if held { "held" } else { "none" }.to_owned());
    let counts = counts.then(|| "counts".to_owned());
    let all = [reason.clone(), warning.clone(), side, webrtc, lists, counts];
    let all: Vec<String> = all.into_iter().flatten().collect();
    match result.as_deref() {
        Some("ok") => all.join(", "),
        other => format!("{other:?}: {}", all.join(", ")),
    }
}

#[test]
fn the_double_answers_each_case_as_the_relay_does() {
    const GONE: &str = "Call-ID not found or tags didn't match";
    const UNKNOWN: &str = "Some(\"error\"): Unknown call-id";
    let (plain, keyed) = ("RTP/AVP 0", "RTP/SAVP 3");
    let (offered, passive, active) = ("? 0, actpass", "? 0, passive", "? 0, active");
    let expected: [&[&str]; 8] = [
        &[plain, keyed, "held", "counts", "none", GONE],
        &[plain, "counts", plain, "none", "counts"],
        &[plain, "counts", UNKNOWN, "none"],
        &[plain, "counts", keyed, "held", GONE, "held", "counts", "none"],
        &[plain, keyed, "counts", "none"],
        &[plain, keyed, plain, keyed, keyed, "counts"],
        &[plain, offered, plain, passive, plain, passive, plain, active, "counts"],
        &[offered, plain, plain, passive, plain, passive, plain, active, "counts"],
    ];
    for (case, expected) in cases(SESSION).into_iter().zip(expected) {
        let mut relay = Relay::default();
        let replies = case.requests.iter().map(|(cookie, body)| {
            let datagram = frame::write(&format!("n.{cookie}"), body);
            let reply = relay.answer(Duration::ZERO, &datagram).expect("a reply");
            told(&Said::read(&reply, SESSION).expect("a reply that reads"))
        });
        assert_eq!(replies.collect::<Vec<_>>(), expected, "{}", case.name);
    }
}

/// The cache turns over at the first request 30 s or more after the last turn,
/// and a turn keeps the replies of the one before.
#[test]
fn a_cookie_is_answered_from_the_cache_for_30_s_at_least_and_then_applied_again() {
    let mut relay = Relay::default();
    let [first, other] = [("n.1", "offer"), ("n.2", "list")].map(|(cookie, command)| {
        let body =
            format!("d7:call-id9:example-17:command{}:{command}8:from-tag6:callere", command.len());
        frame::write(cookie, body.as_bytes())
    });
    relay.answer(Duration::from_secs(29), &first);
    relay.answer(Duration::from_secs(30), &other);
    relay.answer(Duration::from_secs(59), &first);
    assert_eq!(relay.applied(), ["offer", "list"], "held past one turn");
    relay.answer(Duration::from_secs(60), &first);
    assert_eq!(relay.applied(), ["offer", "list", "offer"], "gone at the second");
}
