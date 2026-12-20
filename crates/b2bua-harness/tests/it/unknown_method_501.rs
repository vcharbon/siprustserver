//! A request whose method this node does not recognise is answered
//! `501 Not Implemented` (RFC 3261 §21.5.2), whether it names no call or
//! rides a live dialog; §8.2.1's 405 with `Allow` belongs to a method the node
//! recognises and does not serve. The request is never relayed, and the call
//! it rides goes on.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::B2buaScene;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Agent, Harness};
use sip_message::{SipMessage, SipResponse};

/// The method no SIP specification defines.
const UNKNOWN: &str = "FROB";

/// One request's lines, as its sender writes them by hand.
struct Lines<'a> {
    ruri: &'a str,
    call_id: &'a str,
    from: (String, &'a str),
    to: (String, Option<&'a str>),
    cseq: u32,
    branch: &'a str,
}

/// Send `method` from `from` to `dst` as one datagram, under `lines`.
async fn send_raw(from: &Agent, dst: SocketAddr, method: &str, lines: &Lines<'_>) {
    let to_tag = lines.to.1.map(|t| format!(";tag={t}")).unwrap_or_default();
    let wire = format!(
        "{method} {ruri} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {via};branch=z9hG4bK-{branch}\r\n\
         Max-Forwards: 70\r\n\
         From: <{from_uri}>;tag={from_tag}\r\n\
         To: <{to_uri}>{to_tag}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq} {method}\r\n\
         Content-Length: 0\r\n\r\n",
        ruri = lines.ruri,
        via = from.addr(),
        branch = lines.branch,
        from_uri = lines.from.0,
        from_tag = lines.from.1,
        to_uri = lines.to.0,
        call_id = lines.call_id,
        cseq = lines.cseq,
    );
    from.try_send_datagram(wire.as_bytes(), dst).await.expect("the request leaves");
}

/// Every response queued at `agent` whose CSeq names `method`, after the
/// fabric has had a second to deliver.
async fn responses_to(h: &Harness, agent: &Agent, method: &str) -> Vec<SipResponse> {
    h.advance(Duration::from_millis(1000)).await;
    let mut out = Vec::new();
    while let Some(msg) = agent.take_queued().await {
        if let SipMessage::Response(r) = msg {
            if r.cseq().method().as_str() == method {
                out.push(r);
            }
        }
    }
    out
}

fn statuses(responses: &[SipResponse]) -> Vec<u16> {
    responses.iter().map(SipResponse::status).collect()
}

/// An unknown method naming no call draws 501 under a To-tag minted here
/// (§8.2.6.2), on the unroutable path and on the orphan path a routing key
/// naming no call takes; the refusal is counted under the method's label.
#[tokio::test(start_paused = true)]
async fn an_unknown_method_naming_no_call_draws_501() {
    let s = B2buaScene::new("b2bua-unknown-method-no-call").await;
    let from = format!("sip:alice@{}", s.alice.addr());
    let to = format!("sip:bob@{}", s.b2bua.addr);
    let bare = format!("sip:{}", s.b2bua.addr);
    let keyed = format!("sip:{};callRef=w0%7cnever%7cminted", s.b2bua.addr);

    for (ruri, cseq, branch) in [(&bare, 1, "unknown-bare"), (&keyed, 2, "unknown-keyed")] {
        let lines = Lines {
            ruri,
            call_id: "no-call-here@127.0.0.1",
            from: (from.clone(), "a-tag"),
            to: (to.clone(), None),
            cseq,
            branch,
        };
        send_raw(&s.alice, s.b2bua.addr, UNKNOWN, &lines).await;
        let answers = responses_to(&s.h, &s.alice, UNKNOWN).await;
        assert_eq!(statuses(&answers), vec![501], "{ruri}: RFC 3261 §21.5.2");
        assert!(
            answers[0].to().tag().is_some(),
            "{ruri}: an answer to an untagged request is tagged"
        );
    }
    assert_eq!(s.b2bua.metrics().unroutable_refused_of(UNKNOWN, 501), 1, "the bare one");

    let _ = s.finish().await;
}

/// An unknown method inside a confirmed dialog draws 501 from the B2BUA, is
/// never offered to the callee, and the call ends normally after it.
#[tokio::test(start_paused = true)]
async fn an_unknown_method_in_a_dialog_draws_501_and_the_call_goes_on() {
    let s = B2buaScene::new("b2bua-unknown-method-in-dialog").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let answer = call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let remote_target = answer
        .contacts()
        .as_slice()
        .first()
        .map(|c| c.uri().to_string())
        .expect("the 2xx carries a Contact");
    let call_id = answer.call_id().as_str().to_string();
    let cseq = dialog.local_cseq() + 1;
    let lines = Lines {
        ruri: &remote_target,
        call_id: &call_id,
        from: (answer.from().uri().to_string(), dialog.local_tag()),
        to: (answer.to().uri().to_string(), Some(dialog.remote_tag())),
        cseq,
        branch: "unknown-in-dialog",
    };
    send_raw(&s.alice, s.b2bua.addr, UNKNOWN, &lines).await;
    dialog.set_local_cseq(cseq);
    let answers = responses_to(&s.h, &s.alice, UNKNOWN).await;
    assert_eq!(statuses(&answers), vec![501], "RFC 3261 §21.5.2");
    assert!(
        s.bob.try_receive_tolerating(UNKNOWN, &[]).await.is_none(),
        "the unknown method is not relayed"
    );

    s.hangup(&mut dialog).await;
    let _ = s.finish().await;
}
