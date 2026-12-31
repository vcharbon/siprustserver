//! A key in a body part under a transfer coding, which the stack does not
//! undo, so that no key there is sealed (ADR-0095): a description so coded is
//! refused, and its bytes reach neither the other party nor the log.

use std::time::Duration;

use sip_net::BindUdpOpts;

use crate::sealed_keys::secured;

/// `a=crypto:1 AEAD_AES_256_GCM inline:AAAA`, in base64.
const CODED: &str = "YT1jcnlwdG86MSBBRUFEX0FFU18yNTZfR0NNIGlubGluZTpBQUFB";

#[tokio::test(start_paused = true)]
async fn a_key_in_a_coded_description_is_refused_and_reaches_no_log() {
    let (_guard, log) = observe_testkit::test_buffer();
    let anchored = secured("anchored-coded-part").await;
    let scene = &anchored.scene;
    let peer = "127.0.0.1:5099";
    let opts = BindUdpOpts::new(peer.parse().unwrap(), 16);
    let socket = scene.h.media_element("a stranger").network().bind_udp(opts).await.unwrap();
    let body = format!(
        "--b\r\nContent-Type: application/sdp\r\nContent-Transfer-Encoding: base64\r\n\r\n\
         {CODED}\r\n--b--\r\n"
    );
    let invite = format!(
        "INVITE sip:bob@127.0.0.1:5080 SIP/2.0\r\nVia: SIP/2.0/UDP {peer};branch=z9hG4bK-coded\r\n\
         Max-Forwards: 70\r\nFrom: <sip:alice@127.0.0.1>;tag=coded\r\nTo: <sip:bob@127.0.0.1>\r\n\
         Call-ID: coded@127.0.0.1\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@{peer}>\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed;boundary=b\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    socket.send_to(invite.as_bytes(), scene.b2bua.addr).await.unwrap();
    scene.h.advance(Duration::from_secs(1)).await;
    let answered = socket.recv().await.expect("an answer");
    let answered = String::from_utf8_lossy(&answered.raw).into_owned();
    assert!(answered.starts_with("SIP/2.0 4"), "{answered}");
    assert!(!answered.contains(CODED), "{answered}");
    let to = answered.lines().find(|line| line.starts_with("To: ")).expect("a To line");
    let ack = format!(
        "ACK sip:bob@127.0.0.1:5080 SIP/2.0\r\nVia: SIP/2.0/UDP {peer};branch=z9hG4bK-coded\r\n\
         Max-Forwards: 70\r\nFrom: <sip:alice@127.0.0.1>;tag=coded\r\n{to}\r\n\
         Call-ID: coded@127.0.0.1\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n"
    );
    socket.send_to(ack.as_bytes(), scene.b2bua.addr).await.unwrap();
    scene.h.advance(Duration::from_secs(1)).await;
    assert_eq!(anchored.sessions_allocated(), 0, "no call is made of it");
    let log = log.lines().join("\n");
    assert!(!log.contains(CODED), "{log}");
    anchored.finish().await;
}
