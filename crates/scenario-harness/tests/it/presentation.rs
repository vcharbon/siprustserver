//! An INVITE's [`Presentation`]: raw display names reach the wire quoted and
//! escaped and read back whole, the name forms spell the stack's headers on
//! the datagram, the head quirks spell its header block, and the call
//! completes with an RFC audit that charges nothing.

use scenario_harness::head_quirks::HeadQuirks;
use scenario_harness::realcall::Presentation;
use scenario_harness::Harness;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 49180 RTP/AVP 0\r\n";

#[tokio::test(start_paused = true)]
async fn a_presented_invite_states_its_display_names_and_wire_names() {
    let h = Harness::new("presentation-wire").describe(
        "Display names holding quotes, backslashes, a tab and UTF-8 and compact or \
         odd-cased header names reach the callee as stated",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let from_display = "${jndi:ldap://192.0.2.1/a} \"q\" \\ \t Zoë 東京";
    let to_display = "'; DROP TABLE calls;--";
    let presentation = Presentation {
        from_display: Some(from_display.into()),
        to_display: Some(to_display.into()),
        name_forms: vec![
            ("From".into(), "f".into()),
            ("Call-ID".into(), "cALL-iD".into()),
            ("Content-Length".into(), "l".into()),
        ],
        head_quirks: HeadQuirks::NONE,
        max_forwards: None,
    };

    let mut call = presentation.apply(alice.invite(&bob)).with_sdp(OFFER).send().await;
    let mut uas = bob.receive("INVITE").await;
    let req = uas.request().clone();
    let text = String::from_utf8_lossy(req.image()).into_owned();

    for line in ["\r\nf: \"", "\r\ncALL-iD: ", "\r\nl: "] {
        assert!(text.contains(line), "expected {line:?} in:\n{text}");
    }
    assert!(text.contains(r#"\"q\" \\"#), "quotes and backslash escaped:\n{text}");
    assert_eq!(req.from().display(), Some(from_display));
    assert_eq!(req.to().display(), Some(to_display));
    assert!(req.body().starts_with(b"v=0"), "the offer is framed by the compact length");

    uas.respond(200, "OK").with_sdp(ANSWER).send().await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_presented_invite_at_max_forwards_0_is_refused_483_by_the_hop_check() {
    let h = Harness::new("presentation-max-forwards").describe(
        "An INVITE presented with Max-Forwards 0 reaches the next hop stating it, \
         which refuses it 483",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let hop = h.agent("hop", "127.0.0.1:5070").await;
    let presentation = Presentation { max_forwards: Some(0), ..Presentation::default() };

    let mut call = presentation.apply(alice.invite(&hop)).with_sdp(OFFER).send().await;
    let mut uas = hop.receive("INVITE").await;
    let text = String::from_utf8_lossy(uas.request().image()).into_owned();
    let stated: Vec<&str> = text.lines().filter(|l| l.starts_with("Max-Forwards:")).collect();
    assert_eq!(stated, ["Max-Forwards: 0"], "in place of the stack's 70:\n{text}");
    uas.respond(483, "Too Many Hops").send().await;
    call.expect(483).await;
    hop.receive("ACK").await;

    h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn an_invite_under_every_head_quirk_reads_whole_and_completes() {
    let h = Harness::new("presentation-head-quirks").describe(
        "A header block reordered, folded, split, spaced around its colons and \
         parameters, tight after them, its CSeq tabbed and a long run after \
         its To colon reaches the callee as the same request",
    );
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let presentation = Presentation {
        from_display: Some("a; b=c, d".into()),
        head_quirks: HeadQuirks::from_bits(u16::MAX),
        ..Presentation::default()
    };

    let mut call = presentation
        .apply(alice.invite(&bob))
        .with_header("Supported", "100rel, timer")
        .with_sdp(OFFER)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    let req = uas.request().clone();
    let text = String::from_utf8_lossy(req.image()).into_owned();
    assert!(text.contains(" \t:") && text.contains("\r\n\t;"), "quirks on the wire:\n{text}");
    assert!(text.contains("\r\nCSeq \t:1001\tINVITE\r\n"), "quirks on the wire:\n{text}");
    assert_eq!(req.from().display(), Some("a; b=c, d"));
    assert!(req.from().tag().is_some(), "the From tag reads through the fold");
    assert_eq!(req.body().as_ref(), OFFER.as_bytes());

    uas.respond(200, "OK").with_sdp(ANSWER).send().await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    h.finish().await;
}
