//! The called side of a scripted system, its requests composed by hand so that a test
//! sends any of them twice, byte for byte.

use pivot_interpreter::Outcome;
use scenario_harness::{Agent, Inbound};
use sip_message::SipResponse;

use crate::two_sided::SYSTEM_SDP;

/// The dialog `back` holds with the called party at `bob`.
pub struct Called<'a> {
    back: &'a Agent,
    bob: &'a Agent,
    to: String,
    target: String,
}

impl<'a> Called<'a> {
    pub fn new(back: &'a Agent, bob: &'a Agent) -> Self {
        let target = format!("sip:callee@{}", bob.addr());
        Self { back, bob, to: format!("<{target}>"), target }
    }

    /// `method` numbered `cseq`, on the branch `branch`.
    pub fn request(&self, method: &str, cseq: u32, branch: &str) -> Vec<u8> {
        let over = self.back.transport();
        let (at, to, target) = (self.back.addr(), &self.to, &self.target);
        let by = format!("<sip:system@{at};transport={}>", over.in_via().to_lowercase());
        let sdp = if method == "INVITE" { SYSTEM_SDP } else { "" };
        let typed = if sdp.is_empty() { "" } else { "Content-Type: application/sdp\r\n" };
        format!(
            "{method} {target} SIP/2.0\r\n\
             Via: SIP/2.0/{} {at};branch=z9hG4bK-by-hand-{branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:system@{at}>;tag=by-hand\r\n\
             To: {to}\r\n\
             Call-ID: by-hand@{at}\r\n\
             CSeq: {cseq} {method}\r\n\
             Contact: {by}\r\n\
             {typed}Content-Length: {}\r\n\r\n{sdp}",
            over.in_via(),
            sdp.len(),
        )
        .into_bytes()
    }

    pub async fn send(&self, wire: &[u8]) {
        self.back.try_send_datagram(wire, self.bob.addr()).await.expect("sends");
    }

    /// The called party's final, past its provisionals; the dialog is the one it states.
    pub async fn answered(&mut self) -> SipResponse {
        loop {
            match self.back.recv_any().await.expect("an answer") {
                Inbound::Response(response) if response.status() >= 200 => {
                    self.to = response.to().to_string();
                    return *response;
                }
                Inbound::Response(_) => {}
                Inbound::Request(request) => {
                    panic!("the called party sent a {}", request.request().method())
                }
            }
        }
    }
}

/// The start lines leg `leg` holds that start with `start`, both ways.
pub fn lines(outcome: &Outcome, leg: &str, start: &str) -> Vec<String> {
    let legs = outcome.recording.legs();
    let lines = legs[leg].iter().map(|message| {
        let text = String::from_utf8_lossy(message.wire()).into_owned();
        text.lines().next().unwrap_or_default().to_string()
    });
    lines.filter(|line| line.starts_with(start)).collect()
}
