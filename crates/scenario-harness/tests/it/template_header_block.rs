//! The header block of a message emitted from a template: which name each line
//! carries, and in what order.

use scenario_harness::{Harness, MessageTemplate, TemplateHeader};
use sip_message::Method;

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n";

/// The regenerated headers come first under their full names, whatever name a
/// raw-line template gave them, then the frozen ones in template order under the
/// names given, then `Content-Length`.
#[tokio::test(start_paused = true)]
async fn a_raw_line_templates_block_is_regenerated_then_frozen_then_content_length() {
    let h = Harness::new("template-header-block");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let tmpl = MessageTemplate::request(
        Method::Invite,
        vec![
            TemplateHeader::classified("sUbJeCt", "planning"),
            TemplateHeader::classified("v", "SIP/2.0/UDP 203.0.113.7:5060;branch=z9hG4bK-1"),
            TemplateHeader::classified("X-Trace", "hop-a"),
            TemplateHeader::classified("Content-Type", "application/sdp"),
        ],
        SDP.as_bytes().to_vec(),
    );

    let mut call = alice.invite(&bob).template(&tmpl).send().await;
    let mut uas = bob.receive("INVITE").await;
    let wire = String::from_utf8(uas.request().image().to_vec()).expect("an ASCII image");
    let head = wire.split("\r\n\r\n").next().expect("a head");
    let names: Vec<&str> =
        head.lines().skip(1).filter_map(|l| l.split_once(':')).map(|(name, _)| name).collect();
    let regenerated = ["Via", "Max-Forwards", "From", "To", "Call-ID", "CSeq", "Contact"];
    let frozen = ["sUbJeCt", "X-Trace", "Content-Type"];
    assert_eq!(names, [&regenerated[..], &frozen, &["Content-Length"]].concat());

    uas.respond(200, "OK").with_sdp(SDP).send().await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    h.finish().await;
}
